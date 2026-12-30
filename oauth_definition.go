//go:build !ios_extension && !sidecar_http

// Service definitions (DESIGN-COMPUTE §25.4; R-CONN-1, R-CONN-6, D-CONN-1, D-CONN-14, Q-CONN-1, Q-CONN-2; CONN-M13-03):
// what a connection may be made to, and how. One per id in the signed compute policy's services line (§5.4), which
// ATTEST keeps as the raw JSON the verified document holds and CONN decodes here, strictly; and a person's own, made
// on a desktop by discovery (oauth_discovery.go), which lives in its connection's record alone.
//
// The format is this file's reading of §25.4's list, which names each line's contents and no member names:
//
//	id, name        [a-z][a-z0-9-]{0,23} and the name the apps show; custom is a person's own and no policy's
//	issuer          url, the OIDC issuer; discovery: oidc (<issuer>/.well-known/openid-configuration), rfc8414 (RFC
//	                8414's metadata) or explicit, with endpoints {authorization, token, revocation, userinfo} for
//	                explicit, which the others may carry too; iss_also, the other spellings of iss the issuer writes
//	                (Google's accounts.google.com); iss_template where the issuer names a tenant ({tenantid}, from tid)
//	hosts           the hosts an endpoint may be on: every endpoint, the issuer and its template on one of them, https
//	                on 443; discovery naming another is refused (ServiceDefinition.ReadDiscovery)
//	clients         per platform, each once: desktop's loopback; ios_callback, a private-use scheme (a reversed
//	                domain) or an https host, with a path; android_authorization (Google's AuthorizationClient), or
//	                android_app_link with its host and path and an optional private-use scheme; each path /cb/<id>, so
//	                the redirect names its service (RFC 9700's mix-up defense); client_secret only where a provider
//	                requires one of a native client, which the policy's signers write from URnetwork's vault at signing
//	                (never a repository, and never a person's own, whose secret is its record's); an android_authorization
//	                client's revocation android_revoke_access
//	binding         per_platform: a refresh token serves only devices of the platform whose client minted it;
//	                per_client: one serves every device
//	offline         implicit, nothing asked (Google's installed apps), or scope with the scope that asks for a refresh token
//	identity        the scopes that name the account and the claim the apps show
//	features        each a name, its scopes, the typed tools that use it and its consent words, English first; no
//	                scope no feature or the identity names is ever asked for
//	api_hosts       the hosts the tools may call, https on 443, and the default one
//	paths_case_insensitive  whether the API's paths match whatever their case (Graph's): the rules then match folded
//	rules           service_call's classes (oauth_rules.go)
//	mask            response members that carry a credential, such as a pre-authenticated download URL
//	rotation        none; rotating; or strict, with grace_seconds where the provider offers a grace
//	revocation      rfc7009, its endpoint the definition's or discovery's; or none, with the pages where a person removes
//	                the app, by account kind (work, personal, any)
//	model_rule      any or limited_use (§25.10)
//	confirm         session: the first change an agent makes to a calendar of an account in a session waits for the
//	                person's own yes, which holds for the rest of it (§23.9, calendar_session_yes.go); none, and only what
//	                waits anywhere does. A person's own has none
//	egress          the default route of its calls: auto, or direct once its gate's exit test made it so (Q-CONN-16)
//	gate            G-CONN-<id> (§19.2); a person's own has none
//	disclosure      connect:<id>; connect:custom for a person's own (§25.12)
//	private_hosts   a person's own alone: the hosts it named that are private names of the network, each with its key
//	                pinned at save (spki_sha256, lowercase hex), reached over the overlay (§25.4, §25.8)
//
// Strict: one JSON value; every member name one this file declares at its place, none twice; no null; nothing after
// it; the depth, each list's length and each string's size bounded by OauthSettings; then each line's own rules. A
// refusal names a field and never a value. A definition only narrows a connection made under an older one (Narrow),
// and a policy past its not_after still lists its services, since a definition names only the person's own provider's
// hosts (§25.4).
//
// A ServiceDefinition is immutable once parsed, but for AfterRefresh's copy: every reader shares one. Safe for
// concurrent use.

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// What a refused definition or services line wraps.
var ErrServiceDefinition = errors.New("connected service: a definition this build does not take")

// §25.4's words: identifiers.
const (
	// A person's own definition's id and disclosure (§25.4, §25.12).
	ServiceCustomId         = "custom"
	ServiceCustomDisclosure = "connect:custom"
	// The prefixes of a definition's gate and disclosure, before its id.
	serviceGatePrefix       = "G-CONN-"
	serviceDisclosurePrefix = "connect:"
	// The redirect path's prefix, before the id (§25.5: /cb/<service>).
	serviceRedirectPathPrefix = "/cb/"
	// The template's tenant (Microsoft's {tenantid}).
	serviceTenantPlaceholder = "{tenantid}"
	// The scope that marks an OIDC sign-in (OIDC Core 3.1.2.1).
	serviceOpenIdScope = "openid"
	// English, which every feature's words carry first.
	serviceEnglishLocale = "en"
)

// A client's platform (§25.4): identifiers, the words DeviceSealPlatform uses for devices.
type ServicePlatform string

const (
	ServicePlatformDesktop ServicePlatform = "desktop"
	ServicePlatformIos     ServicePlatform = "ios"
	ServicePlatformAndroid ServicePlatform = "android"
	// ur.io's page Worker (oauth_page_sign_in.go).
	ServicePlatformPage ServicePlatform = "page"
)

// How an issuer's endpoints are found: identifiers.
type ServiceDiscoveryKind string

const (
	ServiceDiscoveryOidc     ServiceDiscoveryKind = "oidc"
	ServiceDiscoveryRfc8414  ServiceDiscoveryKind = "rfc8414"
	ServiceDiscoveryExplicit ServiceDiscoveryKind = "explicit"
)

// A redirect's kind (§25.4's clients): identifiers.
type ServiceRedirectKind string

const (
	ServiceRedirectLoopback             ServiceRedirectKind = "loopback"
	ServiceRedirectIosCallback          ServiceRedirectKind = "ios_callback"
	ServiceRedirectAndroidAuthorization ServiceRedirectKind = "android_authorization"
	ServiceRedirectAndroidAppLink       ServiceRedirectKind = "android_app_link"
	// The key origin's own page, which hands the answer to the one Worker that waits for it.
	ServiceRedirectPageReturn ServiceRedirectKind = "page_return"
)

// A definition's binding: identifiers.
type ServiceBinding string

const (
	ServiceBindingPerPlatform ServiceBinding = "per_platform"
	ServiceBindingPerClient   ServiceBinding = "per_client"
)

// How a refresh token is asked for: identifiers.
type ServiceOfflineKind string

const (
	ServiceOfflineImplicit ServiceOfflineKind = "implicit"
	ServiceOfflineScope    ServiceOfflineKind = "scope"
)

// A definition's rotation: identifiers.
type ServiceRotationKind string

const (
	ServiceRotationNone     ServiceRotationKind = "none"
	ServiceRotationRotating ServiceRotationKind = "rotating"
	ServiceRotationStrict   ServiceRotationKind = "strict"
)

// How a token is revoked: identifiers.
type ServiceRevocationKind string

const (
	ServiceRevocationRfc7009             ServiceRevocationKind = "rfc7009"
	ServiceRevocationAndroidRevokeAccess ServiceRevocationKind = "android_revoke_access"
	ServiceRevocationNone                ServiceRevocationKind = "none"
)

// Which accounts a revocation page serves: identifiers.
type ServiceAccountKind string

const (
	ServiceAccountWork     ServiceAccountKind = "work"
	ServiceAccountPersonal ServiceAccountKind = "personal"
	ServiceAccountAny      ServiceAccountKind = "any"
)

// Where a service's data may go (§25.10): identifiers.
type ServiceModelRule string

const (
	ServiceModelAny        ServiceModelRule = "any"
	ServiceModelLimitedUse ServiceModelRule = "limited_use"
)

// When a service has the person asked before an agent changes a calendar there, beside what asks in any case (§23.9; owner
// decision 1709): identifiers. Empty for a service that has no such rule.
type ServiceConfirmRule string

// Once in each session, for each account.
const ServiceConfirmSession ServiceConfirmRule = "session"

// The patterns of §25.4's names: an id and a feature's name; a typed tool's name; a private-use scheme, RFC 3986's
// scheme with a dot, a reversed domain (RFC 8252 section 7.1); a scope token, RFC 6749's; a claim's name.
var (
	serviceIdPattern      = &lazyRegexp{expression: `^[a-z][a-z0-9-]*$`}
	serviceFeaturePattern = &lazyRegexp{expression: `^[a-z][a-z0-9_-]*$`}
	serviceToolPattern    = &lazyRegexp{expression: `^[a-z][a-z0-9_]*$`}
	serviceSchemePattern  = &lazyRegexp{expression: `^[a-z][a-z0-9+-]*(\.[a-z0-9+-]+)+$`}
	serviceScopePattern   = &lazyRegexp{expression: `^[\x21\x23-\x5b\x5d-\x7e]+$`}
	serviceClaimPattern   = &lazyRegexp{expression: `^[A-Za-z][A-Za-z0-9_]*$`}
	serviceLocalePattern  = &lazyRegexp{expression: `^[a-z]{2,3}(-[A-Za-z0-9]{2,8})*$`}
	serviceClientPattern  = &lazyRegexp{expression: `^[\x21-\x7e]+$`}
)

// Every member name the format declares, exactly as written. encoding/json matches a member to a field whatever its
// case, so a name that differs from a declared one only in case would decode as that field, the last one written
// winning; the strict read refuses any name not here before anything decodes.
var serviceDefinitionMemberNames = serviceJsonMemberNames(reflect.TypeFor[ServiceDefinition]())

// The json names of root's fields and of every struct type its fields reach.
func serviceJsonMemberNames(root reflect.Type) map[string]bool {
	names := map[string]bool{}
	seen := map[reflect.Type]bool{}
	var walk func(t reflect.Type)
	walk = func(t reflect.Type) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct || seen[t] {
			return
		}
		seen[t] = true
		for i := 0; i < t.NumField(); i += 1 {
			field := t.Field(i)
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "" || name == "-" {
				continue
			}
			names[name] = true
			walk(field.Type)
		}
	}
	walk(root)
	return names
}

// §25.4's definition (see the file header for each member).
type ServiceDefinition struct {
	Id                   string                     `json:"id"`
	Name                 string                     `json:"name"`
	Issuer               *ServiceIssuer             `json:"issuer"`
	Hosts                []string                   `json:"hosts"`
	Clients              []*ServiceDefinitionClient `json:"clients"`
	Binding              ServiceBinding             `json:"binding"`
	Offline              *ServiceOffline            `json:"offline"`
	Identity             *ServiceIdentity           `json:"identity"`
	Features             []*ServiceFeature          `json:"features"`
	ApiHosts             *ServiceApiHosts           `json:"api_hosts"`
	PathsCaseInsensitive bool                       `json:"paths_case_insensitive,omitempty"`
	Rules                []*ServiceRule             `json:"rules"`
	Mask                 []string                   `json:"mask"`
	Rotation             *ServiceRotation           `json:"rotation"`
	Revocation           *ServiceRevocation         `json:"revocation"`
	ModelRule            ServiceModelRule           `json:"model_rule"`
	Confirm              ServiceConfirmRule         `json:"confirm,omitempty"`
	Egress               AclComputeEgress           `json:"egress"`
	Gate                 string                     `json:"gate,omitempty"`
	Disclosure           string                     `json:"disclosure"`
	PrivateHosts         []*ServicePrivateHost      `json:"private_hosts,omitempty"`
}

// The issuer and how its endpoints are found.
type ServiceIssuer struct {
	Url         string               `json:"url"`
	Discovery   ServiceDiscoveryKind `json:"discovery"`
	IssAlso     []string             `json:"iss_also,omitempty"`
	IssTemplate string               `json:"iss_template,omitempty"`
	Endpoints   *ServiceEndpoints    `json:"endpoints,omitempty"`
}

// An issuer's endpoints, each an https URL on one of its definition's hosts.
type ServiceEndpoints struct {
	Authorization string `json:"authorization"`
	Token         string `json:"token"`
	Revocation    string `json:"revocation,omitempty"`
	Userinfo      string `json:"userinfo,omitempty"`
}

// One platform's client.
type ServiceDefinitionClient struct {
	Platform ServicePlatform `json:"platform"`
	ClientId string          `json:"client_id"`
	// Only where a provider requires one of a native client (§25.4); never a person's own definition's.
	ClientSecret string           `json:"client_secret,omitempty"`
	Redirect     *ServiceRedirect `json:"redirect"`
	// android_revoke_access for an android_authorization client; empty takes the definition's revocation.
	Revocation ServiceRevocationKind `json:"revocation,omitempty"`
}

// A client's redirect.
type ServiceRedirect struct {
	Kind ServiceRedirectKind `json:"kind"`
	// /cb/<id>, for every kind but android_authorization.
	Path string `json:"path,omitempty"`
	// An ios_callback's private-use scheme, or an android_app_link's fallback one.
	Scheme string `json:"scheme,omitempty"`
	// An ios_callback's https host, an android_app_link's, or a page_return's.
	Host string `json:"host,omitempty"`
}

// How a refresh token is asked for.
type ServiceOffline struct {
	Kind  ServiceOfflineKind `json:"kind"`
	Scope string             `json:"scope,omitempty"`
}

// The account's scopes and the claim the apps show.
type ServiceIdentity struct {
	Scopes []string `json:"scopes"`
	Claim  string   `json:"claim"`
}

// One feature.
type ServiceFeature struct {
	Name   string                `json:"name"`
	Scopes []string              `json:"scopes"`
	Tools  []string              `json:"tools"`
	Words  []*ServiceFeatureWord `json:"words"`
}

// A feature's consent words in one locale.
type ServiceFeatureWord struct {
	Locale string `json:"locale"`
	Text   string `json:"text"`
}

// The hosts the tools may call and the default one.
type ServiceApiHosts struct {
	Hosts   []string `json:"hosts"`
	Default string   `json:"default"`
}

// A definition's rotation.
type ServiceRotation struct {
	Kind ServiceRotationKind `json:"kind"`
	// strict only: the seconds in which the provider still takes a used token (Okta's, §25.3); 0 for none.
	GraceSeconds uint32 `json:"grace_seconds,omitempty"`
}

// A definition's revocation.
type ServiceRevocation struct {
	Kind ServiceRevocationKind `json:"kind"`
	// rfc7009: the endpoint, where the definition names it rather than discovery.
	Endpoint string `json:"endpoint,omitempty"`
	// none: the pages where a person removes the app.
	Pages []*ServiceRevocationPage `json:"pages,omitempty"`
}

// A page where a person removes the app.
type ServiceRevocationPage struct {
	Accounts ServiceAccountKind `json:"accounts"`
	Url      string             `json:"url"`
}

// A person's own definition's private name (§25.8's exception), reached over the overlay with its key pinned: an
// issuer and its API hosts speak https, so a calendar link's plain http to a sidecar (§23.7) has no place here.
type ServicePrivateHost struct {
	Host string `json:"host"`
	// The SHA-256 of the server certificate's SubjectPublicKeyInfo, pinned at save, lowercase hex.
	SpkiSha256 string `json:"spki_sha256"`
}

// A definition refusal naming what was wrong, never a value.
func serviceDefinitionRefusal(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrServiceDefinition, fmt.Sprintf(format, args...))
}

// One policy definition from raw, a member of the services line: the fixtures', and a line's each. A person's own,
// custom, is refused here: it is read from its record (ParseServiceOwnDefinition).
func ParseServiceDefinition(raw []byte, settings *OauthSettings) (*ServiceDefinition, error) {
	definition, err := parseServiceDefinition(raw, settings)
	if err != nil {
		return nil, err
	}
	if definition.Own() {
		return nil, serviceDefinitionRefusal("a policy definition with a person's own id")
	}
	return definition, nil
}

// A person's own definition from raw, as its connection's record keeps it (§25.4, Q-CONN-2).
func ParseServiceOwnDefinition(raw []byte, settings *OauthSettings) (*ServiceDefinition, error) {
	definition, err := parseServiceDefinition(raw, settings)
	if err != nil {
		return nil, err
	}
	if !definition.Own() {
		return nil, serviceDefinitionRefusal("a person's own definition with a policy's id")
	}
	return definition, nil
}

// One definition, strictly, then checked.
func parseServiceDefinition(raw []byte, settings *OauthSettings) (*ServiceDefinition, error) {
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	if settings.DefinitionMaxByteCount < len(raw) {
		return nil, serviceDefinitionRefusal("a definition larger than %d bytes", settings.DefinitionMaxByteCount)
	}
	if err := serviceJsonStrict(raw, settings); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	definition := &ServiceDefinition{}
	if err := decoder.Decode(definition); err != nil {
		return nil, serviceDefinitionRefusal("a definition that does not decode: %v", serviceJsonErrorWithoutValue(err))
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, serviceDefinitionRefusal("more than one value")
	}
	if err := definition.check(settings); err != nil {
		return nil, err
	}
	for _, client := range definition.Clients {
		if client.ClientSecret != "" {
			testHookSecret("oauth_client_secret", []byte(client.ClientSecret))
		}
	}
	return definition, nil
}

// The definition's JSON as the format writes it: the bytes the policy's signers sign, and a record keeps of a person's
// own. Parsing them again gives the same definition.
func (self *ServiceDefinition) Json() ([]byte, error) {
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(self); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buffer.Bytes(), []byte("\n")), nil
}

// Whether this is a person's own definition.
func (self *ServiceDefinition) Own() bool {
	return self.Id == ServiceCustomId
}

// The client for platform, or nil where the definition has none.
func (self *ServiceDefinition) Client(platform ServicePlatform) *ServiceDefinitionClient {
	for _, client := range self.Clients {
		if client.Platform == platform {
			return client
		}
	}
	return nil
}

// The feature by name, or nil.
func (self *ServiceDefinition) Feature(name string) *ServiceFeature {
	for _, feature := range self.Features {
		if feature.Name == name {
			return feature
		}
	}
	return nil
}

// Whether the feature is one this definition names and every scope it needs was granted (§25.5's Scopes granted, §25.6's
// per-token scopes): a feature missing any of its scopes stays off.
func (self *ServiceDefinition) FeatureOn(name string, grantedScopes []string) bool {
	feature := self.Feature(name)
	if feature == nil {
		return false
	}
	for _, scope := range feature.Scopes {
		if !slices.Contains(grantedScopes, scope) {
			return false
		}
	}
	return true
}

// The scopes a sign-in for features asks for (§25.5's Before): the identity's, the offline scope where the definition
// asks by one, and each named feature's, nothing else; refused for a feature the definition does not name.
func (self *ServiceDefinition) Scopes(features []string) ([]string, error) {
	scopes := slices.Clone(self.Identity.Scopes)
	if self.Offline.Kind == ServiceOfflineScope {
		scopes = append(scopes, self.Offline.Scope)
	}
	for _, name := range features {
		feature := self.Feature(name)
		if feature == nil {
			return nil, serviceRefusal(ServiceCodeFeatureMissing, nil, "a feature the definition does not name")
		}
		scopes = append(scopes, feature.Scopes...)
	}
	unique := []string{}
	for _, scope := range scopes {
		if !slices.Contains(unique, scope) {
			unique = append(unique, scope)
		}
	}
	return unique, nil
}

// What a connection made under an older definition still reaches under this one (§25.4's Adding a service, §25.6's
// api_hosts, D-CONN-1): a definition only narrows.
type ServiceNarrowed struct {
	// The API hosts both the record and this definition list, in the record's order.
	ApiHosts []string
	// This definition's default API host where the record lists it; empty otherwise, so a bare path reaches nothing.
	DefaultApiHost string
	// The record's features this definition still names, in the record's order.
	Features []string
}

// The connection's reach under this definition, given what its record lists (see ServiceNarrowed).
func (self *ServiceDefinition) Narrow(recordApiHosts []string, recordFeatures []string) *ServiceNarrowed {
	narrowed := &ServiceNarrowed{ApiHosts: []string{}, Features: []string{}}
	for _, host := range recordApiHosts {
		if slices.Contains(self.ApiHosts.Hosts, host) && !slices.Contains(narrowed.ApiHosts, host) {
			narrowed.ApiHosts = append(narrowed.ApiHosts, host)
		}
	}
	if slices.Contains(narrowed.ApiHosts, self.ApiHosts.Default) {
		narrowed.DefaultApiHost = self.ApiHosts.Default
	}
	for _, name := range recordFeatures {
		if self.Feature(name) != nil && !slices.Contains(narrowed.Features, name) {
			narrowed.Features = append(narrowed.Features, name)
		}
	}
	return narrowed
}

// A person's own definition as a refresh's answer leaves it (§25.4's rotation): strict without grace until a refresh
// answers without a new refresh token, which makes it none. Any other definition, and a refresh that rotated, leave it
// as it is. The answer is a copy where it changes, the record's to write.
func (self *ServiceDefinition) AfterRefresh(rotated bool) *ServiceDefinition {
	if !self.Own() || rotated || self.Rotation.Kind != ServiceRotationStrict || self.Rotation.GraceSeconds != 0 {
		return self
	}
	changed := *self
	changed.Rotation = &ServiceRotation{Kind: ServiceRotationNone}
	return &changed
}

// The grace a strict definition's provider gives a used token, zero for none.
func (self *ServiceRotation) Grace() time.Duration {
	if self == nil || self.Kind != ServiceRotationStrict {
		return 0
	}
	return time.Duration(self.GraceSeconds) * time.Second
}

// The checks after the strict decode (see the file header).
func (self *ServiceDefinition) check(settings *OauthSettings) error {
	own := self.Own()
	if len(self.Id) == 0 || settings.ServiceIdMaxByteCount < len(self.Id) || !serviceIdPattern.MatchString(self.Id) {
		return serviceDefinitionRefusal("an id that is not [a-z][a-z0-9-]{0,%d}", settings.ServiceIdMaxByteCount-1)
	}
	if !serviceWords(self.Name, settings.ServiceNameMaxByteCount) {
		return serviceDefinitionRefusal("a name that is empty, too long or not plain text")
	}
	if err := self.checkHosts(settings); err != nil {
		return err
	}
	if err := self.checkIssuer(settings); err != nil {
		return err
	}
	if err := self.checkClients(settings); err != nil {
		return err
	}
	switch self.Binding {
	case ServiceBindingPerPlatform, ServiceBindingPerClient:
	default:
		return serviceDefinitionRefusal("a binding this build does not know")
	}
	if self.Offline == nil {
		return serviceDefinitionRefusal("no offline")
	}
	switch self.Offline.Kind {
	case ServiceOfflineImplicit:
		if self.Offline.Scope != "" {
			return serviceDefinitionRefusal("an offline of implicit with a scope")
		}
	case ServiceOfflineScope:
		if !serviceScope(self.Offline.Scope, settings) {
			return serviceDefinitionRefusal("an offline scope that is no scope token")
		}
	default:
		return serviceDefinitionRefusal("an offline this build does not know")
	}
	if err := self.checkIdentityAndFeatures(settings); err != nil {
		return err
	}
	if self.ApiHosts == nil || len(self.ApiHosts.Hosts) == 0 || !slices.Contains(self.ApiHosts.Hosts, self.ApiHosts.Default) {
		return serviceDefinitionRefusal("api_hosts without hosts or without its default among them")
	}
	for index, host := range self.ApiHosts.Hosts {
		if !serviceHostName(host, settings) || slices.Contains(self.ApiHosts.Hosts[:index], host) {
			return serviceDefinitionRefusal("api_hosts holds a host that is not lowercase DNS labels, or one twice")
		}
	}
	if self.Rules == nil {
		return serviceDefinitionRefusal("no rules")
	}
	if own && 0 < len(self.Rules) {
		return serviceDefinitionRefusal("a person's own definition with rules: its rules are the defaults alone")
	}
	for _, rule := range self.Rules {
		if rule == nil {
			return serviceDefinitionRefusal("rules[] holds nothing")
		}
		if err := rule.check(self, settings); err != nil {
			return err
		}
	}
	if self.Mask == nil {
		return serviceDefinitionRefusal("no mask")
	}
	for index, member := range self.Mask {
		if member == "" || slices.Contains(self.Mask[:index], member) {
			return serviceDefinitionRefusal("mask holds an empty member, or one twice")
		}
	}
	if err := self.checkRotationAndRevocation(settings); err != nil {
		return err
	}
	switch self.ModelRule {
	case ServiceModelAny, ServiceModelLimitedUse:
	default:
		return serviceDefinitionRefusal("a model_rule this build does not know")
	}
	if own && self.ModelRule != ServiceModelAny {
		return serviceDefinitionRefusal("a person's own definition whose model_rule is not any")
	}
	switch self.Confirm {
	case "", ServiceConfirmSession:
	default:
		return serviceDefinitionRefusal("a confirm this build does not know")
	}
	if own && self.Confirm != "" {
		return serviceDefinitionRefusal("a person's own definition with a confirm")
	}
	switch self.Egress {
	case AclComputeEgressAuto, AclComputeEgressDirect:
	default:
		return serviceDefinitionRefusal("an egress a definition does not take: auto or direct")
	}
	if own {
		if self.Gate != "" || self.Disclosure != ServiceCustomDisclosure {
			return serviceDefinitionRefusal("a person's own definition with a gate, or a disclosure other than connect:custom")
		}
	} else if self.Gate != serviceGatePrefix+self.Id || self.Disclosure != serviceDisclosurePrefix+self.Id {
		return serviceDefinitionRefusal("a gate or disclosure that does not name the definition's id")
	}
	return self.checkPrivateHosts(settings)
}

// hosts: lowercase DNS labels, each once, at least one.
func (self *ServiceDefinition) checkHosts(settings *OauthSettings) error {
	if len(self.Hosts) == 0 {
		return serviceDefinitionRefusal("no hosts")
	}
	for index, host := range self.Hosts {
		if !serviceHostName(host, settings) || slices.Contains(self.Hosts[:index], host) {
			return serviceDefinitionRefusal("hosts holds a host that is not lowercase DNS labels, or one twice")
		}
	}
	return nil
}

// issuer: an https URL on a host, its discovery, its other spellings and template, its endpoints.
func (self *ServiceDefinition) checkIssuer(settings *OauthSettings) error {
	issuer := self.Issuer
	if issuer == nil {
		return serviceDefinitionRefusal("no issuer")
	}
	if err := self.checkEndpointUrl(issuer.Url, true); err != nil {
		return serviceDefinitionRefusal("issuer.url: %v", err)
	}
	switch issuer.Discovery {
	case ServiceDiscoveryOidc, ServiceDiscoveryRfc8414:
	case ServiceDiscoveryExplicit:
		if issuer.Endpoints == nil {
			return serviceDefinitionRefusal("an explicit issuer without its endpoints")
		}
	default:
		return serviceDefinitionRefusal("issuer.discovery this build does not know")
	}
	if issuer.Endpoints != nil {
		if err := self.checkEndpoints(issuer.Endpoints); err != nil {
			return err
		}
	}
	for index, iss := range issuer.IssAlso {
		host := iss
		if strings.Contains(iss, "://") {
			if err := self.checkEndpointUrl(iss, true); err != nil {
				return serviceDefinitionRefusal("issuer.iss_also: %v", err)
			}
			parsed, _ := url.Parse(iss)
			host = parsed.Hostname()
		}
		if !slices.Contains(self.Hosts, host) || iss == issuer.Url || slices.Contains(issuer.IssAlso[:index], iss) {
			return serviceDefinitionRefusal("issuer.iss_also holds a spelling on no host of the definition's, the issuer's own, or one twice")
		}
	}
	if issuer.IssTemplate != "" {
		if strings.Count(issuer.IssTemplate, serviceTenantPlaceholder) != 1 {
			return serviceDefinitionRefusal("issuer.iss_template without {tenantid} exactly once")
		}
		if err := self.checkEndpointUrl(strings.Replace(issuer.IssTemplate, serviceTenantPlaceholder, "tenant", 1), true); err != nil {
			return serviceDefinitionRefusal("issuer.iss_template: %v", err)
		}
	}
	return nil
}

// An issuer's endpoints: authorization and token at least, each on a host.
func (self *ServiceDefinition) checkEndpoints(endpoints *ServiceEndpoints) error {
	if endpoints.Authorization == "" || endpoints.Token == "" {
		return serviceDefinitionRefusal("endpoints without authorization or token")
	}
	for _, endpoint := range []string{endpoints.Authorization, endpoints.Token, endpoints.Revocation, endpoints.Userinfo} {
		if endpoint == "" {
			continue
		}
		if err := self.checkEndpointUrl(endpoint, true); err != nil {
			return serviceDefinitionRefusal("an endpoint: %v", err)
		}
	}
	return nil
}

// An https URL on 443 on one of the definition's hosts (onHosts), with no userinfo, query or fragment.
func (self *ServiceDefinition) checkEndpointUrl(text string, onHosts bool) error {
	parsed, err := url.Parse(text)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Opaque != "" || parsed.RawQuery != "" ||
		parsed.Fragment != "" || strings.Contains(text, "#") || strings.Contains(text, "?") {
		return errors.New("not an https URL with no userinfo, query or fragment")
	}
	if port := parsed.Port(); port != "" && port != "443" {
		return errors.New("an https URL on a port other than 443")
	}
	if onHosts && !slices.Contains(self.Hosts, parsed.Hostname()) {
		return errors.New("on a host the definition does not list")
	}
	return nil
}

// clients: each platform once, its redirect's kind its platform's, each redirect's path /cb/<id>.
func (self *ServiceDefinition) checkClients(settings *OauthSettings) error {
	if len(self.Clients) == 0 {
		return serviceDefinitionRefusal("no clients")
	}
	redirectPath := serviceRedirectPathPrefix + self.Id
	for index, client := range self.Clients {
		if client == nil || client.Redirect == nil {
			return serviceDefinitionRefusal("clients[] without its redirect")
		}
		if slices.ContainsFunc(self.Clients[:index], func(other *ServiceDefinitionClient) bool { return other.Platform == client.Platform }) {
			return serviceDefinitionRefusal("clients[] names a platform twice")
		}
		if settings.DefinitionStringMaxByteCount < len(client.ClientId) || !serviceClientPattern.MatchString(client.ClientId) {
			return serviceDefinitionRefusal("clients[].client_id that is empty or not printable ASCII")
		}
		if client.ClientSecret != "" && (self.Own() || !serviceClientPattern.MatchString(client.ClientSecret)) {
			return serviceDefinitionRefusal("clients[].client_secret in a person's own definition, or not printable ASCII")
		}
		redirect := client.Redirect
		switch client.Platform {
		case ServicePlatformDesktop:
			if redirect.Kind != ServiceRedirectLoopback || redirect.Path != redirectPath || redirect.Scheme != "" || redirect.Host != "" {
				return serviceDefinitionRefusal("a desktop client whose redirect is not the loopback on /cb/<id>")
			}
		case ServicePlatformIos:
			if self.Own() {
				return serviceDefinitionRefusal("a person's own definition with a client other than desktop's")
			}
			scheme, host := redirect.Scheme != "", redirect.Host != ""
			if redirect.Kind != ServiceRedirectIosCallback || redirect.Path != redirectPath || scheme == host ||
				(scheme && !serviceSchemePattern.MatchString(redirect.Scheme)) || (host && !serviceHostName(redirect.Host, settings)) {
				return serviceDefinitionRefusal("an ios client whose redirect is not a callback, a scheme or an https host, on /cb/<id>")
			}
		case ServicePlatformAndroid:
			if self.Own() {
				return serviceDefinitionRefusal("a person's own definition with a client other than desktop's")
			}
			switch redirect.Kind {
			case ServiceRedirectAndroidAuthorization:
				if redirect.Path != "" || redirect.Scheme != "" || redirect.Host != "" {
					return serviceDefinitionRefusal("an android_authorization client with a redirect address")
				}
			case ServiceRedirectAndroidAppLink:
				if redirect.Path != redirectPath || !serviceHostName(redirect.Host, settings) ||
					(redirect.Scheme != "" && !serviceSchemePattern.MatchString(redirect.Scheme)) {
					return serviceDefinitionRefusal("an android_app_link client without its host and /cb/<id>, or with a scheme that is no reversed domain")
				}
			default:
				return serviceDefinitionRefusal("an android client whose redirect is neither android_authorization nor android_app_link")
			}
		case ServicePlatformPage:
			if err := self.checkPageClient(client, settings); err != nil {
				return err
			}
		default:
			return serviceDefinitionRefusal("clients[] names a platform this build does not know")
		}
		switch client.Revocation {
		case "":
		case ServiceRevocationAndroidRevokeAccess:
			if redirect.Kind != ServiceRedirectAndroidAuthorization {
				return serviceDefinitionRefusal("android_revoke_access on a client that is not android_authorization")
			}
		default:
			return serviceDefinitionRefusal("clients[].revocation other than android_revoke_access")
		}
	}
	return nil
}

// identity and features: scope tokens, features named once each, words English first, no scope twice in a feature.
func (self *ServiceDefinition) checkIdentityAndFeatures(settings *OauthSettings) error {
	identity := self.Identity
	if identity == nil || identity.Scopes == nil || !serviceClaimPattern.MatchString(identity.Claim) {
		return serviceDefinitionRefusal("an identity without its scopes or its claim")
	}
	for index, scope := range identity.Scopes {
		if !serviceScope(scope, settings) || slices.Contains(identity.Scopes[:index], scope) {
			return serviceDefinitionRefusal("identity.scopes holds no scope token, or one twice")
		}
	}
	oidc := slices.Contains(identity.Scopes, serviceOpenIdScope)
	if self.Issuer.Discovery == ServiceDiscoveryOidc && !oidc {
		return serviceDefinitionRefusal("an OIDC issuer whose identity does not ask openid")
	}
	if len(self.Features) == 0 {
		return serviceDefinitionRefusal("no features")
	}
	for index, feature := range self.Features {
		if feature == nil || !serviceFeaturePattern.MatchString(feature.Name) || settings.ServiceIdMaxByteCount < len(feature.Name) ||
			slices.ContainsFunc(self.Features[:index], func(other *ServiceFeature) bool { return other.Name == feature.Name }) {
			return serviceDefinitionRefusal("features[] holds a name that is not [a-z][a-z0-9_-]*, or one twice")
		}
		if len(feature.Scopes) == 0 {
			return serviceDefinitionRefusal("a feature without scopes")
		}
		for scopeIndex, scope := range feature.Scopes {
			if !serviceScope(scope, settings) || slices.Contains(feature.Scopes[:scopeIndex], scope) {
				return serviceDefinitionRefusal("features[].scopes holds no scope token, or one twice")
			}
		}
		if feature.Tools == nil {
			return serviceDefinitionRefusal("a feature without its tools, [] for none")
		}
		for toolIndex, tool := range feature.Tools {
			if !serviceToolPattern.MatchString(tool) || slices.Contains(feature.Tools[:toolIndex], tool) {
				return serviceDefinitionRefusal("features[].tools holds a name that is not [a-z][a-z0-9_]*, or one twice")
			}
		}
		if len(feature.Words) == 0 || feature.Words[0] == nil || feature.Words[0].Locale != serviceEnglishLocale {
			return serviceDefinitionRefusal("a feature whose words are not English first")
		}
		for wordIndex, word := range feature.Words {
			if word == nil || !serviceLocalePattern.MatchString(word.Locale) || !serviceWords(word.Text, settings.DefinitionStringMaxByteCount) ||
				slices.ContainsFunc(feature.Words[:wordIndex], func(other *ServiceFeatureWord) bool { return other.Locale == word.Locale }) {
				return serviceDefinitionRefusal("features[].words holds a locale twice, or words that are empty or not plain text")
			}
		}
	}
	return nil
}

// rotation and revocation: known kinds, a grace only for strict and within the bound, pages for none.
func (self *ServiceDefinition) checkRotationAndRevocation(settings *OauthSettings) error {
	if self.Rotation == nil {
		return serviceDefinitionRefusal("no rotation")
	}
	switch self.Rotation.Kind {
	case ServiceRotationNone, ServiceRotationRotating:
		if self.Rotation.GraceSeconds != 0 {
			return serviceDefinitionRefusal("a grace on a rotation that is not strict")
		}
	case ServiceRotationStrict:
		if settings.RotationGraceMax < self.Rotation.Grace() {
			return serviceDefinitionRefusal("a grace longer than %s", settings.RotationGraceMax)
		}
	default:
		return serviceDefinitionRefusal("a rotation this build does not know")
	}
	if self.Own() && (self.Rotation.Kind == ServiceRotationRotating || self.Rotation.GraceSeconds != 0) {
		return serviceDefinitionRefusal("a person's own definition that is not strict without grace, or none")
	}
	revocation := self.Revocation
	if revocation == nil {
		return serviceDefinitionRefusal("no revocation")
	}
	switch revocation.Kind {
	case ServiceRevocationRfc7009:
		if 0 < len(revocation.Pages) {
			return serviceDefinitionRefusal("an rfc7009 revocation with pages")
		}
		if revocation.Endpoint == "" && (self.Issuer.Endpoints == nil || self.Issuer.Endpoints.Revocation == "") && self.Issuer.Discovery == ServiceDiscoveryExplicit {
			return serviceDefinitionRefusal("an rfc7009 revocation with no endpoint and no discovery to name one")
		}
		if revocation.Endpoint != "" {
			if err := self.checkEndpointUrl(revocation.Endpoint, true); err != nil {
				return serviceDefinitionRefusal("revocation.endpoint: %v", err)
			}
		}
	case ServiceRevocationNone:
		if revocation.Endpoint != "" || (!self.Own() && len(revocation.Pages) == 0) {
			return serviceDefinitionRefusal("a revocation of none with an endpoint, or without the page where a person removes the app")
		}
		for index, page := range revocation.Pages {
			if page == nil || (page.Accounts != ServiceAccountWork && page.Accounts != ServiceAccountPersonal && page.Accounts != ServiceAccountAny) ||
				slices.ContainsFunc(revocation.Pages[:index], func(other *ServiceRevocationPage) bool { return other.Accounts == page.Accounts }) {
				return serviceDefinitionRefusal("revocation.pages holds an account kind this build does not know, or one twice")
			}
			if err := self.checkEndpointUrl(page.Url, false); err != nil {
				return serviceDefinitionRefusal("revocation.pages[].url: %v", err)
			}
		}
	default:
		return serviceDefinitionRefusal("a revocation this build does not know")
	}
	return nil
}

// private_hosts: a person's own alone, each a host it names, with a pin or plain http, not both.
func (self *ServiceDefinition) checkPrivateHosts(settings *OauthSettings) error {
	if self.PrivateHosts == nil {
		return nil
	}
	if !self.Own() {
		return serviceDefinitionRefusal("a policy definition with private hosts")
	}
	for index, private := range self.PrivateHosts {
		if private == nil || !(slices.Contains(self.Hosts, private.Host) || slices.Contains(self.ApiHosts.Hosts, private.Host)) ||
			slices.ContainsFunc(self.PrivateHosts[:index], func(other *ServicePrivateHost) bool { return other.Host == private.Host }) {
			return serviceDefinitionRefusal("private_hosts holds a host the definition does not name, or one twice")
		}
		pin, err := hex.DecodeString(private.SpkiSha256)
		if err != nil || len(pin) != sha256.Size || strings.ToLower(private.SpkiSha256) != private.SpkiSha256 {
			return serviceDefinitionRefusal("private_hosts holds a host whose pin is not a SHA-256 in lowercase hex")
		}
	}
	return nil
}

// The egress hosts a session of this definition may reach (oauth_egress.go): each of hosts on 443, a private name
// over the overlay with its key pinned where private_hosts names it.
func (self *ServiceDefinition) EgressHosts(hosts []string) []*ServiceEgressHost {
	egressHosts := []*ServiceEgressHost{}
	for _, host := range hosts {
		egressHost := &ServiceEgressHost{Name: host, Port: serviceEgressHttpsPort}
		for _, private := range self.PrivateHosts {
			if private.Host == host {
				egressHost.Private = true
				egressHost.PinnedSpkiSha256, _ = hex.DecodeString(private.SpkiSha256)
			}
		}
		egressHosts = append(egressHosts, egressHost)
	}
	return egressHosts
}

// Lowercase DNS labels within the settings' length.
func serviceHostName(host string, settings *OauthSettings) bool {
	return host != "" && len(host) <= settings.HostMaxByteCount && serviceEgressHostPattern.MatchString(host) && strings.Contains(host, ".")
}

// An RFC 6749 scope token within the settings' string bound.
func serviceScope(scope string, settings *OauthSettings) bool {
	return len(scope) <= settings.DefinitionStringMaxByteCount && serviceScopePattern.MatchString(scope)
}

// Plain text a screen may show: valid UTF-8, not empty, within maxByteCount, with no control, format or bidirectional
// character, and no space at either end.
func serviceWords(text string, maxByteCount int) bool {
	if text == "" || maxByteCount < len(text) || !utf8.ValidString(text) || strings.TrimSpace(text) != text {
		return false
	}
	for _, r := range text {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// The policy's services line, decoded (§25.4): its definitions by id, in the line's order.
type ServiceDefinitions struct {
	// The verified policy's version they came from, which a connection records beside the definition's id (§25.6); 0
	// where no policy is verified.
	PolicyVersion uint64
	definitions   []*ServiceDefinition
}

// The definition by id, or nil: nil for every id where the policy carries no services line.
func (self *ServiceDefinitions) Get(id string) *ServiceDefinition {
	if self == nil {
		return nil
	}
	for _, definition := range self.definitions {
		if definition.Id == id {
			return definition
		}
	}
	return nil
}

// Every definition, in the line's order. The caller must not change them.
func (self *ServiceDefinitions) List() []*ServiceDefinition {
	if self == nil {
		return nil
	}
	return slices.Clone(self.definitions)
}

// The services line raw holds, a JSON array of definitions, each strictly as ParseServiceDefinition reads one, each id
// once, none a person's own; empty raw for a policy with no services line, which lists none.
func ParseServiceDefinitions(raw []byte, policyVersion uint64, settings *OauthSettings) (*ServiceDefinitions, error) {
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	definitions := &ServiceDefinitions{PolicyVersion: policyVersion}
	if len(raw) == 0 {
		return definitions, nil
	}
	if settings.DefinitionsLineMaxByteCount < len(raw) {
		return nil, serviceDefinitionRefusal("a services line larger than %d bytes", settings.DefinitionsLineMaxByteCount)
	}
	if err := serviceJsonStrict(raw, settings); err != nil {
		return nil, err
	}
	members := []json.RawMessage{}
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, serviceDefinitionRefusal("a services line that is not an array")
	}
	if settings.DefinitionMaxCount < len(members) {
		return nil, serviceDefinitionRefusal("a services line of more than %d definitions", settings.DefinitionMaxCount)
	}
	for index, member := range members {
		definition, err := ParseServiceDefinition(member, settings)
		if err != nil {
			return nil, fmt.Errorf("services[%d]: %w", index, err)
		}
		if definitions.Get(definition.Id) != nil {
			return nil, serviceDefinitionRefusal("a services line naming an id twice")
		}
		definitions.definitions = append(definitions.definitions, definition)
	}
	return definitions, nil
}

// The definitions a device may connect: the newest verified policy's services, else none (Q-CONN-1). Implementations
// are safe for concurrent use.
type ServiceDefinitionSource interface {
	ServiceDefinitions() (*ServiceDefinitions, error)
}

// A ServiceDefinitionSource over the device's compute policy store (ATTEST, §5.4): the newest verified policy's
// services line whatever its not_after, parsed once per policy. No policy verified, or one with no services line, lists
// no service, so nothing is connectable; a line this build cannot read is an error, and lists none either.
type ServicePolicyDefinitionSource struct {
	newest   func() (*ComputePolicy, error)
	settings *OauthSettings

	stateLock sync.Mutex
	// the policy the cache was parsed from, and what it gave
	cachedPolicy      *ComputePolicy
	cachedDefinitions *ServiceDefinitions
}

// A source over newest, ComputePolicyStore's Newest in production, which answers nil for no policy verified.
func NewServicePolicyDefinitionSource(newest func() (*ComputePolicy, error), settings *OauthSettings) *ServicePolicyDefinitionSource {
	if settings == nil {
		settings = DefaultOauthSettings()
	}
	return &ServicePolicyDefinitionSource{newest: newest, settings: settings}
}

// See ServiceDefinitionSource.
func (self *ServicePolicyDefinitionSource) ServiceDefinitions() (*ServiceDefinitions, error) {
	policy, err := self.newest()
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return &ServiceDefinitions{}, nil
	}
	cached := func() *ServiceDefinitions {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.cachedPolicy == policy {
			return self.cachedDefinitions
		}
		return nil
	}()
	if cached != nil {
		return cached, nil
	}
	definitions, err := ParseServiceDefinitions(policy.Services, policy.Version, self.settings)
	if err != nil {
		return nil, err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.cachedPolicy, self.cachedDefinitions = policy, definitions
	}()
	return definitions, nil
}

// A JSON error's words without the value encoding/json quotes in some of them.
func serviceJsonErrorWithoutValue(err error) string {
	var typeError *json.UnmarshalTypeError
	if errors.As(err, &typeError) {
		return "a member of the wrong type at " + typeError.Field
	}
	var syntaxError *json.SyntaxError
	if errors.As(err, &syntaxError) {
		return "not json"
	}
	text := err.Error()
	if name, ok := strings.CutPrefix(text, "json: unknown field "); ok {
		return "an unknown member " + name
	}
	return "not of the format"
}

// raw held to the strict rules before it is decoded: valid UTF-8; each object's member names declared ones, exactly as
// written, each once; no null; the depth, each list's or object's length and each string's size within the settings'
// bounds; one value and nothing after it.
func serviceJsonStrict(raw []byte, settings *OauthSettings) error {
	if !utf8.Valid(raw) {
		return serviceDefinitionRefusal("not utf-8")
	}
	type frame struct {
		object  bool
		keyNext bool
		count   int
		names   map[string]bool
	}
	stack := []*frame{}
	valueDone := func() {
		if 0 < len(stack) && stack[len(stack)-1].object {
			stack[len(stack)-1].keyNext = true
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	values := 0
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return serviceDefinitionRefusal("not json")
		}
		if len(stack) == 0 {
			values += 1
			if 1 < values {
				return serviceDefinitionRefusal("more than one value")
			}
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{', '[':
				if 0 < len(stack) {
					top := stack[len(stack)-1]
					top.count += 1
					if settings.DefinitionListMaxCount < top.count {
						return serviceDefinitionRefusal("a list or object of more than %d entries", settings.DefinitionListMaxCount)
					}
				}
				if settings.DefinitionMaxDepth <= len(stack) {
					return serviceDefinitionRefusal("nested deeper than %d", settings.DefinitionMaxDepth)
				}
				stack = append(stack, &frame{object: delim == '{', keyNext: delim == '{', names: map[string]bool{}})
			default:
				stack = stack[:len(stack)-1]
				valueDone()
			}
			continue
		}
		if text, ok := token.(string); ok && settings.DefinitionStringMaxByteCount < len(text) {
			return serviceDefinitionRefusal("a string longer than %d bytes", settings.DefinitionStringMaxByteCount)
		}
		if 0 < len(stack) && stack[len(stack)-1].keyNext {
			top := stack[len(stack)-1]
			name, _ := token.(string)
			if !serviceDefinitionMemberNames[name] {
				return serviceDefinitionRefusal("a member name the format does not declare, in any case")
			}
			if top.names[name] {
				return serviceDefinitionRefusal("a member written twice")
			}
			top.names[name] = true
			top.keyNext = false
			continue
		}
		if token == nil {
			return serviceDefinitionRefusal("a null")
		}
		if 0 < len(stack) {
			top := stack[len(stack)-1]
			top.count += 1
			if settings.DefinitionListMaxCount < top.count {
				return serviceDefinitionRefusal("a list or object of more than %d entries", settings.DefinitionListMaxCount)
			}
		}
		valueDone()
	}
	if values != 1 {
		return serviceDefinitionRefusal("no value")
	}
	return nil
}

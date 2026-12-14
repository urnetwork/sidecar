//go:build !ios_extension && !sidecar_http

// The signed policy's plan definitions (DESIGN-COMPUTE §5.4 and §30.4, PLAN-M12-01).
// The live source uses the verified policy's lifetime without requesting a freshness ticket (QD-1742).
// It exposes only enabled plans. Reads of the immutable decoded set are safe for concurrent use.
// Hosts are HTTPS origins. The API line holds the methods and origin-relative paths for both requests.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"path"
	"reflect"
	"slices"
	"strings"
	"time"
)

// A plans line or definition outside the signed format.
var ErrPlanDefinitionRefused = errors.New("plan definition refused")

// The ids and sign-in kinds §30.4 names.
const (
	PlanIdChatGpt        = "chatgpt"
	PlanIdGrok           = "grok"
	PlanSignInBrowser    = "browser"
	PlanSignInDeviceCode = "device_code"
)

// One provider plan. On is explicitly present even when false.
type PlanDefinition struct {
	Id         string         `json:"id"`
	Name       string         `json:"name"`
	On         *bool          `json:"on"`
	SignIn     PlanSignIn     `json:"signin"`
	Hosts      PlanHosts      `json:"hosts"`
	Api        PlanApi        `json:"api"`
	Renewal    PlanRenewal    `json:"renewal"`
	Errors     PlanErrorCodes `json:"errors"`
	Disclosure string         `json:"disclosure"`
}

// The public inputs for sign-in. Browser registration uses S256 and a name hint.
// Device-code sign-in carries scopes and a referrer.
type PlanSignIn struct {
	Kind               string   `json:"kind"`
	ClientId           string   `json:"client_id"`
	Pkce               string   `json:"pkce,omitempty"`
	RegisterAtFirstUse bool     `json:"register_at_first_use,omitempty"`
	NameHint           string   `json:"name_hint,omitempty"`
	Scopes             []string `json:"scopes,omitempty"`
	Referrer           string   `json:"referrer,omitempty"`
}

// The two HTTPS origins a plan allows for credentials.
type PlanHosts struct {
	Issuer string `json:"issuer"`
	Api    string `json:"api"`
}

// Responses use POST with storage off and streaming on. Models uses GET.
type PlanApi struct {
	Responses PlanApiEndpoint `json:"responses"`
	Models    PlanApiEndpoint `json:"models"`
	Store     bool            `json:"store"`
	Stream    bool            `json:"stream"`
}

// One method and absolute path on the API origin.
type PlanApiEndpoint struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

// Strict renewal with no grace. Zero lifetime uses the token response's own lifetime.
type PlanRenewal struct {
	Kind               string `json:"kind"`
	GraceSeconds       int64  `json:"grace_seconds"`
	AccessTokenSeconds int64  `json:"access_token_seconds,omitempty"`
}

// Codes with distinct outcomes on a plan call or renewal.
type PlanErrorCodes struct {
	Limit      []string `json:"limit"`
	NotAllowed []string `json:"not_allowed"`
	Revoked    []string `json:"revoked"`
}

// The enabled definitions in one policy's order.
type PlanDefinitions struct {
	PolicyVersion uint64
	definitions   []*PlanDefinition
}

// A copy of the enabled plan by its id, or nil.
func (self *PlanDefinitions) Get(id string) *PlanDefinition {
	if self != nil {
		for _, definition := range self.definitions {
			if definition.Id == id {
				return definition.clone()
			}
		}
	}
	return nil
}

// Independent copies of all enabled definitions in policy order.
func (self *PlanDefinitions) List() []*PlanDefinition {
	if self == nil {
		return nil
	}
	definitions := make([]*PlanDefinition, 0, len(self.definitions))
	for _, definition := range self.definitions {
		definitions = append(definitions, definition.clone())
	}
	return definitions
}

// Copies the slices and the explicit enablement bit for the caller.
func (self *PlanDefinition) clone() *PlanDefinition {
	clone := *self
	on := *self.On
	clone.On = &on
	clone.SignIn.Scopes = slices.Clone(self.SignIn.Scopes)
	clone.Errors.Limit = slices.Clone(self.Errors.Limit)
	clone.Errors.NotAllowed = slices.Clone(self.Errors.NotAllowed)
	clone.Errors.Revoked = slices.Clone(self.Errors.Revoked)
	return &clone
}

// Whether a request URL has one of the plan's signed origins. The caller checks each outbound request
// and uses a transport that refuses redirects carrying credentials.
func (self *PlanDefinition) AllowsUrl(target string) bool {
	if self == nil || self.On == nil || !*self.On {
		return false
	}
	parsed, err := url.Parse(target)
	if err != nil || parsed.Scheme != "https" || parsed.User != nil || parsed.Opaque != "" || parsed.Host == "" {
		return false
	}
	origin := "https://" + strings.TrimSuffix(parsed.Host, ":443")
	return origin == strings.TrimSuffix(self.Hosts.Issuer, ":443") || origin == strings.TrimSuffix(self.Hosts.Api, ":443")
}

// Decodes one bounded, strictly typed plans line. An absent line lists no plans. Refuses the whole line
// if any definition is invalid or any id appears twice, including disabled definitions.
func ParsePlanDefinitions(raw []byte, policyVersion uint64, settings *PlanSettings) (*PlanDefinitions, error) {
	result := &PlanDefinitions{PolicyVersion: policyVersion}
	if len(raw) == 0 {
		return result, nil
	}
	if settings == nil {
		settings = DefaultPlanSettings()
	}
	if settings.DefinitionLineMaxByteCount < len(raw) {
		return nil, fmt.Errorf("%w: plans line exceeds its byte limit", ErrPlanDefinitionRefused)
	}
	limits := &AttestSettings{
		PolicyMaxDepth:           settings.DefinitionMaxDepth,
		PolicyMaxListCount:       settings.DefinitionMaxListCount,
		PolicyMaxStringByteCount: settings.DefinitionMaxStringByteCount,
	}
	if err := computePolicyJsonStrict(raw, reflect.TypeFor[[]*PlanDefinition](), limits); err != nil {
		return nil, fmt.Errorf("%w: %s", ErrPlanDefinitionRefused, err)
	}
	var definitions []*PlanDefinition
	if err := json.Unmarshal(raw, &definitions); err != nil {
		return nil, fmt.Errorf("%w: plans line does not decode", ErrPlanDefinitionRefused)
	}
	seenPlanIds := map[string]bool{}
	for index, definition := range definitions {
		if err := definition.check(settings); err != nil {
			return nil, fmt.Errorf("%w: plans[%d]: %s", ErrPlanDefinitionRefused, index, err)
		}
		if seenPlanIds[definition.Id] {
			return nil, fmt.Errorf("%w: a plan id appears twice", ErrPlanDefinitionRefused)
		}
		seenPlanIds[definition.Id] = true
		if *definition.On {
			result.definitions = append(result.definitions, definition)
		}
	}
	return result, nil
}

// Checks the closed plan ids, sign-in modes, credential origins and response contracts.
func (self *PlanDefinition) check(settings *PlanSettings) error {
	if self.On == nil || self.Disclosure != "plan:"+self.Id || !serviceClientPattern.MatchString(self.SignIn.ClientId) {
		return errors.New("enablement, public client id or disclosure is invalid")
	}
	for _, origin := range []string{self.Hosts.Issuer, self.Hosts.Api} {
		host, ok := strings.CutPrefix(strings.TrimSuffix(origin, ":443"), "https://")
		if !ok || settings.HostMaxByteCount < len(host) || !computePolicyHostPattern.MatchString(host) {
			return errors.New("issuer or API origin is not a DNS host over HTTPS on port 443")
		}
	}
	if self.Api.Store || !self.Api.Stream ||
		self.Api.Responses.Method != computePolicyMethodPost || !planApiPath(self.Api.Responses.Path, "/responses") ||
		self.Api.Models.Method != computePolicyMethodGet || !planApiPath(self.Api.Models.Path, "/models") {
		return errors.New("API requires safe Responses and Models paths, with storage off and streaming on")
	}
	if self.Renewal.Kind != string(ServiceRotationStrict) || self.Renewal.GraceSeconds != 0 {
		return errors.New("renewal must be strict with zero grace")
	}
	switch self.Id {
	case PlanIdChatGpt:
		if self.Name != "ChatGPT" || self.SignIn.Kind != PlanSignInBrowser || self.SignIn.Pkce != "S256" ||
			!self.SignIn.RegisterAtFirstUse || !serviceWords(self.SignIn.NameHint, settings.DefinitionMaxStringByteCount) || self.SignIn.Referrer != "" {
			return errors.New("ChatGPT needs browser registration with S256 and a name hint")
		}
		if self.Renewal.AccessTokenSeconds <= 0 || math.MaxInt64/int64(time.Second) < self.Renewal.AccessTokenSeconds {
			return errors.New("ChatGPT needs a positive access token lifetime in range")
		}
	case PlanIdGrok:
		if self.Name != "Grok" || self.SignIn.Kind != PlanSignInDeviceCode || len(self.SignIn.Scopes) == 0 ||
			!serviceWords(self.SignIn.Referrer, settings.DefinitionMaxStringByteCount) || self.SignIn.Pkce != "" ||
			self.SignIn.RegisterAtFirstUse || self.SignIn.NameHint != "" || self.Renewal.AccessTokenSeconds != 0 {
			return errors.New("Grok needs device-code sign-in with scopes, a referrer and the response's token lifetime")
		}
	default:
		return errors.New("unknown plan id")
	}
	if slices.ContainsFunc(self.SignIn.Scopes, func(scope string) bool { return !serviceScopePattern.MatchString(scope) }) ||
		computePolicyDuplicate(self.SignIn.Scopes) {
		return errors.New("a sign-in scope is invalid or repeated")
	}
	seenCodes := map[string]bool{}
	for _, codes := range [][]string{self.Errors.Limit, self.Errors.NotAllowed, self.Errors.Revoked} {
		if len(codes) == 0 {
			return errors.New("each error outcome needs a code")
		}
		for _, code := range codes {
			if seenCodes[code] || !computePolicyWordPattern.MatchString(code) {
				return errors.New("an error code is invalid or repeated")
			}
			seenCodes[code] = true
		}
	}
	return nil
}

// A literal absolute path on the API origin with the required endpoint name.
func planApiPath(text, suffix string) bool {
	return strings.HasSuffix(text, suffix) && computePolicyPathPattern.MatchString(text) &&
		!strings.ContainsAny(text, "{}") && path.Clean(text) == text
}

// The plans available from the device's current verified policy.
type PlanDefinitionSource interface {
	PlanDefinitions() (*PlanDefinitions, error)
}

// Reads the current policy through its existing lifetime and clock-floor gate.
type PlanPolicyDefinitionSource struct {
	gate     *ComputePolicyGate
	settings PlanSettings
}

// Binds plan reads to a device's policy gate with settings owned by this source.
func NewPlanPolicyDefinitionSource(gate *ComputePolicyGate, settings *PlanSettings) *PlanPolicyDefinitionSource {
	if settings == nil {
		settings = DefaultPlanSettings()
	}
	return &PlanPolicyDefinitionSource{gate: gate, settings: *settings}
}

// Reads a fresh policy snapshot each time, with no fallback to a superseded line.
func (self *PlanPolicyDefinitionSource) PlanDefinitions() (*PlanDefinitions, error) {
	if self.gate == nil {
		return nil, ErrComputePolicyNotCurrent
	}
	policy, err := self.gate.PolicyCurrent()
	if err != nil {
		return nil, err
	}
	return ParsePlanDefinitions(policy.Plans, policy.Version, &self.settings)
}

// This Sidecar's plan definitions, read at each call from its newest verified policy through its remote-work gate, the
// policy's own lifetime and clock floors and no ticket (QD-1742); or an error wrapping ErrComputeComponentUnavailable
// that says why there is none, and then no plan is listed and none signs in. The source holds the plan defaults until
// the Sidecar's settings carry a PlanSettings (settings.go is reserved; plan_settings.go).
func (self *Sidecar) PlanDefinitionSource() (PlanDefinitionSource, error) {
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return nil, err
	}
	return NewPlanPolicyDefinitionSource(gate, DefaultPlanSettings()), nil
}

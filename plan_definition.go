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
	// The one name this app signs in under. No line may name another, so it never passes for somebody else's.
	planAppName = "URnetwork"
)

// One provider plan. On is explicitly present even when false.
type PlanDefinition struct {
	Id     string     `json:"id"`
	Name   string     `json:"name"`
	On     *bool      `json:"on"`
	SignIn PlanSignIn `json:"signin"`
	Hosts  PlanHosts  `json:"hosts"`
	Api    PlanApi    `json:"api"`
	// What holds for each model of the company's list that says nothing of it.
	ModelDefaults PlanModelDefaults `json:"model_defaults,omitzero"`
	Renewal       PlanRenewal       `json:"renewal"`
	Errors        PlanErrorCodes    `json:"errors"`
	Disclosure    string            `json:"disclosure"`
	ModelFamilies []PlanModelFamily `json:"model_families,omitempty"`
	// The strength and measured settings each listed model runs in (plan_strength.go). A model it does not list runs in a
	// strong harness.
	ModelStrengths []PlanModelStrength `json:"model_strengths,omitempty"`
}

// The public inputs for sign-in. Browser registration uses S256.
// Device-code sign-in carries scopes and a referrer.
type PlanSignIn struct {
	Kind string `json:"kind"`
	// The company's dynamic client, which issues one for each person, or the client it gave this app by its own name.
	ClientId           string `json:"client_id"`
	Pkce               string `json:"pkce,omitempty"`
	RegisterAtFirstUse bool   `json:"register_at_first_use,omitempty"`
	// The name the company shows the person: this app's own, as each line must say.
	NameHint string   `json:"name_hint"`
	Scopes   []string `json:"scopes,omitempty"`
	// The scope without which the person did not allow the use of the plan.
	PlanScope string `json:"plan_scope"`
	// The API the tokens are for (RFC 8707), on the plan's API origin; empty for a company that names none.
	Resource string `json:"resource,omitempty"`
	Referrer string `json:"referrer,omitempty"`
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

// See PlanDefinition.ModelDefaults. OpenAI's list gives a model's name alone.
type PlanModelDefaults struct {
	ContextWindow int64 `json:"context_window,omitempty"`
	MaxOutput     int64 `json:"max_output,omitempty"`
	// The first is the one a new session takes.
	Efforts []InferEffort `json:"efforts,omitempty"`
	Images  bool          `json:"images,omitempty"`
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
	clone.ModelDefaults.Efforts = slices.Clone(self.ModelDefaults.Efforts)
	clone.ModelFamilies = slices.Clone(self.ModelFamilies)
	clone.ModelStrengths = clonePlanModelStrengths(self.ModelStrengths)
	clone.Errors.Limit = slices.Clone(self.Errors.Limit)
	clone.Errors.NotAllowed = slices.Clone(self.Errors.NotAllowed)
	clone.Errors.Revoked = slices.Clone(self.Errors.Revoked)
	return &clone
}

// Whether other is the same definition. A newer policy that changed something else holds it word for word.
func (self *PlanDefinition) equal(other *PlanDefinition) bool {
	return self != nil && other != nil && reflect.DeepEqual(self, other)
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
	definitions, _, err := parsePlanDefinitions(raw, policyVersion, settings)
	return definitions, err
}

// ParsePlanDefinitions, with the class of the step that refused the line, for the support log (plan_support.go).
func parsePlanDefinitions(raw []byte, policyVersion uint64, settings *PlanSettings) (*PlanDefinitions, SupportLogPlanDefinitionsRefusal, error) {
	result := &PlanDefinitions{PolicyVersion: policyVersion}
	if len(raw) == 0 {
		return result, 0, nil
	}
	if settings == nil {
		settings = DefaultPlanSettings()
	}
	if settings.DefinitionLineMaxByteCount < len(raw) {
		return nil, SupportLogPlanDefinitionsRefusalTooLong, fmt.Errorf("%w: plans line exceeds its byte limit", ErrPlanDefinitionRefused)
	}
	limits := &AttestSettings{
		PolicyMaxDepth:           settings.DefinitionMaxDepth,
		PolicyMaxListCount:       settings.DefinitionMaxListCount,
		PolicyMaxStringByteCount: settings.DefinitionMaxStringByteCount,
	}
	if err := computePolicyJsonStrict(raw, reflect.TypeFor[[]*PlanDefinition](), limits); err != nil {
		return nil, SupportLogPlanDefinitionsRefusalNotStrict, fmt.Errorf("%w: %s", ErrPlanDefinitionRefused, err)
	}
	var definitions []*PlanDefinition
	if err := json.Unmarshal(raw, &definitions); err != nil {
		return nil, SupportLogPlanDefinitionsRefusalNotDecoded, fmt.Errorf("%w: plans line does not decode", ErrPlanDefinitionRefused)
	}
	seenPlanIds := map[string]bool{}
	for index, definition := range definitions {
		if definition == nil {
			return nil, SupportLogPlanDefinitionsRefusalDefinition, ErrPlanDefinitionRefused
		}
		if refusal, err := definition.check(settings); err != nil {
			return nil, refusal, fmt.Errorf("%w: plans[%d]: %s", ErrPlanDefinitionRefused, index, err)
		}
		if seenPlanIds[definition.Id] {
			return nil, SupportLogPlanDefinitionsRefusalIdRepeated, fmt.Errorf("%w: a plan id appears twice", ErrPlanDefinitionRefused)
		}
		seenPlanIds[definition.Id] = true
		if *definition.On {
			result.definitions = append(result.definitions, definition)
		}
	}
	return result, 0, nil
}

// Checks the closed plan ids, sign-in modes, credential origins and response contracts. A refusal names its class.
func (self *PlanDefinition) check(settings *PlanSettings) (SupportLogPlanDefinitionsRefusal, error) {
	if self == nil || self.On == nil || self.Disclosure != "plan:"+self.Id || !serviceClientPattern.MatchString(self.SignIn.ClientId) {
		return SupportLogPlanDefinitionsRefusalDefinition, errors.New("enablement, public client id or disclosure is invalid")
	}
	for _, origin := range []string{self.Hosts.Issuer, self.Hosts.Api} {
		host, ok := strings.CutPrefix(strings.TrimSuffix(origin, ":443"), "https://")
		if !ok || settings.HostMaxByteCount < len(host) || !computePolicyHostPattern.MatchString(host) {
			return SupportLogPlanDefinitionsRefusalHosts, errors.New("issuer or API origin is not a DNS host over HTTPS on port 443")
		}
	}
	if self.Api.Store || !self.Api.Stream ||
		self.Api.Responses.Method != computePolicyMethodPost || !planApiPath(self.Api.Responses.Path, "/responses") ||
		self.Api.Models.Method != computePolicyMethodGet || !planApiPath(self.Api.Models.Path, "/models") {
		return SupportLogPlanDefinitionsRefusalApi, errors.New("API requires safe Responses and Models paths, with storage off and streaming on")
	}
	defaults := &self.ModelDefaults
	if defaults.ContextWindow < 0 || defaults.MaxOutput < 0 || defaults.ContextWindow < defaults.MaxOutput || !planEffortsValid(defaults.Efforts) {
		return SupportLogPlanDefinitionsRefusalDefinition, errors.New("what holds for a listed model doesn't read")
	}
	if self.Renewal.Kind != string(ServiceRotationStrict) || self.Renewal.GraceSeconds != 0 {
		return SupportLogPlanDefinitionsRefusalRenewal, errors.New("renewal must be strict with zero grace")
	}
	switch self.Id {
	case PlanIdChatGpt:
		if self.Name != "ChatGPT" || self.SignIn.Kind != PlanSignInBrowser || self.SignIn.Pkce != "S256" ||
			!self.SignIn.RegisterAtFirstUse || self.SignIn.Resource == "" || self.SignIn.Referrer != "" {
			return SupportLogPlanDefinitionsRefusalSignIn, errors.New("ChatGPT needs browser registration with S256 and the API its tokens are for")
		}
		if self.Renewal.AccessTokenSeconds <= 0 || math.MaxInt64/int64(time.Second) < self.Renewal.AccessTokenSeconds {
			return SupportLogPlanDefinitionsRefusalRenewal, errors.New("ChatGPT needs a positive access token lifetime in range")
		}
	case PlanIdGrok:
		if self.Name != "Grok" || self.SignIn.Kind != PlanSignInDeviceCode || len(self.SignIn.Scopes) == 0 ||
			!serviceWords(self.SignIn.Referrer, settings.DefinitionMaxStringByteCount) || self.SignIn.Pkce != "" ||
			self.SignIn.RegisterAtFirstUse || self.Renewal.AccessTokenSeconds != 0 {
			return SupportLogPlanDefinitionsRefusalSignIn, errors.New("Grok needs device-code sign-in with scopes, a referrer and the response's token lifetime")
		}
	default:
		return SupportLogPlanDefinitionsRefusalUnknownPlan, errors.New("unknown plan id")
	}
	if self.SignIn.NameHint != planAppName {
		return SupportLogPlanDefinitionsRefusalSignIn, errors.New("a plan is signed in to under this app's own name alone")
	}
	if !slices.Contains(self.SignIn.Scopes, self.SignIn.PlanScope) || !slices.Contains(self.SignIn.Scopes, planOpenIdScope) {
		return SupportLogPlanDefinitionsRefusalScopes, errors.New("the scopes ask for no account or no use of the plan")
	}
	if self.SignIn.Resource != "" && self.SignIn.Resource != self.Hosts.Api && !strings.HasPrefix(self.SignIn.Resource, self.Hosts.Api+"/") {
		return SupportLogPlanDefinitionsRefusalSignIn, errors.New("the tokens are for an API that is not the plan's")
	}
	if !self.validPlanReviewFamilies() {
		return SupportLogPlanDefinitionsRefusalDefinition, errors.New("an invalid or ambiguous plan model family")
	}
	if !self.validModelStrengths() {
		return SupportLogPlanDefinitionsRefusalDefinition, errors.New("an invalid or ambiguous plan model strength")
	}
	if slices.ContainsFunc(self.SignIn.Scopes, func(scope string) bool { return !serviceScopePattern.MatchString(scope) }) ||
		computePolicyDuplicate(self.SignIn.Scopes) {
		return SupportLogPlanDefinitionsRefusalScopes, errors.New("a sign-in scope is invalid or repeated")
	}
	seenCodes := map[string]bool{}
	for _, codes := range [][]string{self.Errors.Limit, self.Errors.NotAllowed, self.Errors.Revoked} {
		if len(codes) == 0 {
			return SupportLogPlanDefinitionsRefusalErrorCodes, errors.New("each error outcome needs a code")
		}
		for _, code := range codes {
			if seenCodes[code] || !computePolicyWordPattern.MatchString(code) {
				return SupportLogPlanDefinitionsRefusalErrorCodes, errors.New("an error code is invalid or repeated")
			}
			seenCodes[code] = true
		}
	}
	return 0, nil
}

// Whether each of efforts is one this build knows, named once.
func planEffortsValid(efforts []InferEffort) bool {
	for index, effort := range efforts {
		if !slices.Contains(inferEffortOrder, effort) || slices.Contains(efforts[:index], effort) {
			return false
		}
	}
	return true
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
	// the Sidecar's support-log report of each policy version's line, or nil to write none (plan_support.go)
	report *planDefinitionsReport
}

// Binds plan reads to a device's policy gate with settings owned by this source. It writes no support log: the
// Sidecar's own source does (Sidecar.PlanDefinitionSource).
func NewPlanPolicyDefinitionSource(gate *ComputePolicyGate, settings *PlanSettings) *PlanPolicyDefinitionSource {
	return newPlanPolicyDefinitionSource(gate, settings, nil)
}

// A source whose reads report to report, which may be nil.
func newPlanPolicyDefinitionSource(gate *ComputePolicyGate, settings *PlanSettings, report *planDefinitionsReport) *PlanPolicyDefinitionSource {
	if settings == nil {
		settings = DefaultPlanSettings()
	}
	return &PlanPolicyDefinitionSource{gate: gate, settings: *settings, report: report}
}

// Reads a fresh policy snapshot each time, with no fallback to a superseded line. The first read of each policy
// version writes what its line listed, or why it was refused, to the support log.
func (self *PlanPolicyDefinitionSource) PlanDefinitions() (*PlanDefinitions, error) {
	if self.gate == nil {
		return nil, ErrComputePolicyNotCurrent
	}
	policy, err := self.gate.PolicyCurrent()
	if err != nil {
		return nil, err
	}
	definitions, refusal, err := parsePlanDefinitions(policy.Plans, policy.Version, &self.settings)
	self.report.read(policy.Version, definitions, refusal, err)
	return definitions, err
}

// Has the device fetch newer policies from now on (ComputePolicyGate.Want): the next one may turn a plan off, or take the
// place of one that expired.
func (self *PlanPolicyDefinitionSource) WantPlanDefinitions() {
	if self.gate != nil {
		self.gate.Want()
	}
}

// This Sidecar's plan definitions, read at each call from its newest verified policy through its remote-work gate, the
// policy's own lifetime and clock floors and no ticket (QD-1742), each policy version's outcome written once to its
// support log; or an error wrapping ErrComputeComponentUnavailable that says why there is none, and then no plan is
// listed and none signs in.
func (self *Sidecar) PlanDefinitionSource() (PlanDefinitionSource, error) {
	gate, err := self.ComputePolicyGate()
	if err != nil {
		return nil, err
	}
	plans, err := sidecarComputeComponent[sidecarPlans](self, planComponentName)
	if err != nil {
		return nil, err
	}
	return newPlanPolicyDefinitionSource(gate, self.planSettings(), plans.report), nil
}

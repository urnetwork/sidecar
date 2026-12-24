//go:build !ios_extension && !sidecar_http

// The providers a person may connect their own API key for (DESIGN-THIRD-PASS §56.2; D-OWN-1, D-OWN-3): each one's host,
// paths, form of call, headers, key page and disclosure, as the core ships them. Nothing on a network or in a policy adds
// a host here, and a key works in a build that holds no compute policy (Q-OWN-3). What a policy may take away is
// provider_key_policy.go's.
//
// The hosts, paths and headers were read in each provider's own reference on 2026-12-23; §56's Research lists the pages.
// Package values are fixed, and every function is safe for concurrent use.

package sidecar

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// A provider's id: identifiers, kept in a key's record.
const (
	ProviderKeyAnthropic  = "anthropic"
	ProviderKeyOpenAi     = "openai"
	ProviderKeyGemini     = "gemini"
	ProviderKeyXai        = "xai"
	ProviderKeyOpenRouter = "openrouter"
	// An address the person entered, of any service that speaks OpenAI's Chat Completions.
	ProviderKeyCustom = "custom"
)

const (
	// The family of a key's disclosure (§56.9), followed by the provider's id.
	providerKeyDisclosurePrefix = "key:"
	// Anthropic's version of the API, which its reference has every request name.
	providerKeyAnthropicVersion = "2026-10-21"
)

// How a request carries the key.
type providerKeyAuth int

const (
	// Authorization: Bearer <key>.
	providerKeyAuthBearer providerKeyAuth = iota
	// x-goog-api-key: <key>, which Google's list of models takes.
	providerKeyAuthGoogle
)

// One provider as the core ships it.
type ProviderKeyDefinition struct {
	// One of the ids above.
	Id string
	// The company's name, as the person reads it; empty for custom, whose host stands for it.
	Name string
	// The host its key goes to, on port 443; empty for custom, whose address is in the key's record.
	Host string
	// Names whose every host is the provider's own: no address a person enters may lie under one.
	Domains []string
	// The form of its calls, and the paths of a call and of the list of models, each from the host's root; custom's from
	// the address's path.
	Form       InferApiForm
	CallPath   string
	ModelsPath string
	// The path that judges the key alone, where the list answers without one: OpenRouter's. Empty where the list does it.
	KeyPath string
	// What the keys of this provider begin with, where its own pages say so, so one pasted in another's field is refused
	// before it is sent anywhere.
	KeyPrefixes []string
	// The page where the person makes and deletes keys; empty for custom.
	KeyPageUrl string

	// how the list of models takes the key; every call takes it as a bearer token
	modelsAuth providerKeyAuth
	// the headers every request carries
	headers map[string]string
}

// The providers, in the order the apps show them.
var providerKeyDefinitions = []*ProviderKeyDefinition{
	{
		Id: ProviderKeyAnthropic, Name: "Anthropic", Host: "api.anthropic.com",
		Domains: []string{"anthropic.com", "claude.com", "claude.ai"},
		Form:    InferApiMessages, CallPath: "/v1/messages", ModelsPath: "/v1/models",
		KeyPrefixes: []string{"sk-ant-"},
		KeyPageUrl:  "https://platform.claude.com/keys/api-keys",
		headers:     map[string]string{"anthropic-version": providerKeyAnthropicVersion},
	},
	{
		Id: ProviderKeyOpenAi, Name: "OpenAI", Host: "api.openai.com",
		Domains: []string{"openai.com", "chatgpt.com"},
		Form:    InferApiResponses, CallPath: "/v1/responses", ModelsPath: "/v1/models",
		KeyPageUrl: "https://platform.openai.com/api-keys",
	},
	{
		Id: ProviderKeyGemini, Name: "Google", Host: "generativelanguage.googleapis.com",
		Domains: []string{"generativelanguage.googleapis.com", "aistudio.google.com"},
		Form:    InferApiChatCompletions, CallPath: "/v1beta/openai/chat/completions", ModelsPath: "/v1beta/models",
		KeyPageUrl: "https://aistudio.google.com/apikey",
		modelsAuth: providerKeyAuthGoogle,
	},
	{
		Id: ProviderKeyXai, Name: "xAI", Host: "api.grok.com",
		Domains: []string{"x.ai", "grok.com"},
		Form:    InferApiResponses, CallPath: "/v1/responses", ModelsPath: "/v1/models",
		KeyPageUrl: "https://console.x.ai/team/default/api-keys",
	},
	{
		Id: ProviderKeyOpenRouter, Name: "OpenRouter", Host: "openrouter.ai",
		Domains: []string{"openrouter.ai"},
		Form:    InferApiChatCompletions, CallPath: "/api/v1/chat/completions", ModelsPath: "/api/v1/models", KeyPath: "/api/v1/key",
		KeyPrefixes: []string{"sk-or-"},
		KeyPageUrl:  "https://openrouter.ai/settings/keys",
	},
	{
		Id:   ProviderKeyCustom,
		Form: InferApiChatCompletions, CallPath: "/chat/completions", ModelsPath: "/models",
	},
}

// The providers a key may be connected for, in the order the apps show them, custom last. Each is the caller's to read
// and not to change.
func ProviderKeyDefinitions() []*ProviderKeyDefinition {
	return slices.Clone(providerKeyDefinitions)
}

// The provider of id, nil for none.
func ProviderKeyDefinitionOf(id string) *ProviderKeyDefinition {
	for _, definition := range providerKeyDefinitions {
		if definition.Id == id {
			return definition
		}
	}
	return nil
}

// The id of the disclosure a person acknowledges before a key of the provider is taken (§56.9).
func (self *ProviderKeyDefinition) DisclosureId() string {
	return providerKeyDisclosurePrefix + self.Id
}

// The slug the provider's models carry (§56.5): anthropickey, or for custom its label's, such as workkey.
func (self *ProviderKeyDefinition) Slug(label string) string {
	if self.Id == ProviderKeyCustom {
		return label + providerKeySlugSuffix
	}
	return self.Id + providerKeySlugSuffix
}

// The slug a network's list of providers names (compute.providers, §56.9): the provider's own, and customkey for every
// address, so that a list never has to name what a member called it.
func (self *ProviderKeyDefinition) RuleSlug() string {
	return self.Id + providerKeySlugSuffix
}

// The slug a network's list of providers names for a model whose provider's slug is slug: the slug itself, but customkey
// for every address a person entered, whatever they called it.
func computeRuleProvider(slug string) string {
	if !ProviderKeySlug(slug) || slices.ContainsFunc(providerKeyDefinitions, func(definition *ProviderKeyDefinition) bool { return definition.RuleSlug() == slug }) {
		return slug
	}
	return ProviderKeyCustom + providerKeySlugSuffix
}

// The disclosure of the key whose models carry slug: a listed provider's own, and custom's for every address.
func providerKeyDisclosureIdOfSlug(slug string) string {
	for _, definition := range providerKeyDefinitions {
		if definition.Id != ProviderKeyCustom && definition.RuleSlug() == slug {
			return definition.DisclosureId()
		}
	}
	return providerKeyDisclosurePrefix + ProviderKeyCustom
}

// Whether label names an address (§56.2): a lowercase letter, then letters and digits, at most the settings' bytes, and
// a slug no listed provider has. custom is refused too, since customkey stands for every address in a network's list.
func ProviderKeyLabelValid(label string, settings *ProviderKeySettings) bool {
	if label == "" || settings.LabelMaxByteCount < len(label) || label[0] < 'a' || 'z' < label[0] || !inferValidProvider(label) {
		return false
	}
	return ProviderKeyDefinitionOf(label) == nil
}

// Another provider whose keys begin as key does, nil for none: such a key is refused before it is sent, since sending it
// would show one company the key of another.
func providerKeyOfAnother(id string, key []byte) *ProviderKeyDefinition {
	for _, definition := range providerKeyDefinitions {
		if definition.Id == id {
			continue
		}
		for _, prefix := range definition.KeyPrefixes {
			if strings.HasPrefix(string(key), prefix) {
				return definition
			}
		}
	}
	return nil
}

// Where one key's requests go: the definition with the address its record holds.
type providerKeyEndpoint struct {
	definition *ProviderKeyDefinition
	host       string
	port       uint16
	// before the definition's paths; empty for a listed provider
	basePath string
	// an Anthropic workspace, for a key that is scoped to the whole organization; empty for none
	workspace string
}

// The endpoint of source, whose provider the core lists and whose address, for custom, holds to §56.3's rules.
func (self *ProviderKeySource) endpoint() *providerKeyEndpoint {
	definition := ProviderKeyDefinitionOf(self.Provider)
	if definition == nil {
		return nil
	}
	endpoint := &providerKeyEndpoint{definition: definition, host: definition.Host, port: providerKeyHttpsPort, workspace: self.Workspace}
	if definition.Id == ProviderKeyCustom {
		address, err := readProviderKeyAddress(self.Address)
		if err != nil {
			return nil
		}
		endpoint.host, endpoint.port, endpoint.basePath = address.Host, address.Port, address.Path
	}
	return endpoint
}

// The URL of path at the endpoint, with a port only where it isn't 443.
func (self *providerKeyEndpoint) url(path string) string {
	authority := self.host
	if self.port != providerKeyHttpsPort {
		authority += ":" + strconv.Itoa(int(self.port))
	}
	return "https://" + authority + self.basePath + path
}

// Puts the provider's headers and the key on request. A nil key leaves the key out, as the check of a list that may
// answer without one asks.
func (self *providerKeyEndpoint) authorize(request *http.Request, auth providerKeyAuth, key []byte) {
	for name, value := range self.definition.headers {
		request.Header.Set(name, value)
	}
	if self.workspace != "" {
		request.Header.Set("anthropic-workspace-id", self.workspace)
	}
	if key == nil {
		return
	}
	switch auth {
	case providerKeyAuthGoogle:
		request.Header.Set("x-goog-api-key", string(key))
	default:
		request.Header.Set("Authorization", "Bearer "+string(key))
	}
}

//go:build !ios_extension && !sidecar_http

// The lists of models the providers answer a key with (DESIGN-THIRD-PASS §56.2, §56.5, §56.6), read into one form. A
// member a list leaves out stays unknown here, and is never guessed: the window, the efforts and the price each say
// whether somebody gave them. What the release's table knows is added by provider_key_table.go, and what the person
// enters by them.
//
//	Anthropic   data[]{id, display_name, max_input_tokens, max_tokens, capabilities}, in pages by after_id
//	OpenAI      data[]{id}
//	Google      models[]{name: models/<id>, displayName, inputTokenLimit, outputTokenLimit, thinking,
//	            supportedGenerationMethods}, in pages by pageToken
//	xAI         data[]{id, context_length, capabilities.reasoning_effort, prices in cents for 100 million tokens}
//	OpenRouter  data[]{id, name, context_length, top_provider, supported_parameters, architecture, pricing in dollars
//	            for one token, as decimals}
//	an address  data[]{id}
//
// Functions here are pure.

package sidecar

import (
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
)

// One model as a provider lists it.
type ProviderKeyListed struct {
	// The provider's own id.
	Id string `json:"id"`
	// The name the provider shows; empty for none.
	Title string `json:"title,omitempty"`
	// Tokens; 0 where the list doesn't say.
	Window    int64 `json:"window,omitempty"`
	MaxOutput int64 `json:"max_output,omitempty"`
	// Lowest first; empty where the list names none, whatever that means at its provider.
	Efforts []InferEffort `json:"efforts,omitempty"`
	// Whether a request may ask it to think as much as it decides to: Anthropic's alone.
	Adaptive bool `json:"adaptive,omitempty"`
	Images   bool `json:"images,omitempty"`
	// Whether it takes text and tools and answers in text: yes, no, or unknown where the list doesn't say.
	Fit ProviderKeyFit `json:"fit"`
	// Nil is "price unknown".
	Price *ProviderKeyPrice `json:"price,omitempty"`
	// Its place among the lab's newest, which a new key has ticked, from 1; 0 for the others.
	Newest int `json:"newest,omitempty"`
}

// Whether a listed model can run an agent: identifiers.
type ProviderKeyFit string

const (
	ProviderKeyFitYes     ProviderKeyFit = "yes"
	ProviderKeyFitNo      ProviderKeyFit = "no"
	ProviderKeyFitUnknown ProviderKeyFit = "unknown"
)

// The page after one, as the query of the next request; empty for the last.
type providerKeyListPage struct {
	models []*ProviderKeyListed
	next   string
}

// The query of a list's first page: the most a page may hold, where the provider has pages.
func providerKeyListQuery(provider string) string {
	switch provider {
	case ProviderKeyAnthropic:
		return "limit=1000"
	case ProviderKeyGemini:
		return "pageSize=1000"
	}
	return ""
}

// One page of provider's list, read on day (2026-12-23), which its prices carry. A model whose id no call could send is
// left out. An error says the answer is no list.
func parseProviderKeyList(provider string, content []byte, day string, settings *ProviderKeySettings) (*providerKeyListPage, error) {
	noList := fmt.Errorf("%w: its answer is no list of models", ErrProviderKeyUnreachable)
	body := struct {
		Data          []json.RawMessage `json:"data"`
		Models        []json.RawMessage `json:"models"`
		HasMore       bool              `json:"has_more"`
		LastId        string            `json:"last_id"`
		NextPageToken string            `json:"nextPageToken"`
	}{}
	if json.Unmarshal(content, &body) != nil {
		return nil, noList
	}
	items, read := body.Data, providerKeyListedPlain
	page := &providerKeyListPage{}
	switch provider {
	case ProviderKeyAnthropic:
		read = providerKeyListedAnthropic
		if body.HasMore && body.LastId != "" {
			page.next = providerKeyListQuery(provider) + "&after_id=" + url.QueryEscape(body.LastId)
		}
	case ProviderKeyGemini:
		items, read = body.Models, providerKeyListedGemini
		if body.NextPageToken != "" {
			page.next = providerKeyListQuery(provider) + "&pageToken=" + url.QueryEscape(body.NextPageToken)
		}
	case ProviderKeyXai:
		read = providerKeyListedXai
	case ProviderKeyOpenRouter:
		read = providerKeyListedOpenRouter
	}
	if items == nil {
		return nil, noList
	}
	for _, item := range items {
		listed, err := read(item, day)
		if err != nil || listed == nil {
			continue
		}
		if settings.CheckModelMaxCount <= len(page.models) {
			break
		}
		if listed.Title = strings.TrimSpace(listed.Title); !connectionTextValid(listed.Title, settings.ModelIdMaxByteCount) {
			listed.Title = ""
		}
		listed.Window, listed.MaxOutput = max(0, listed.Window), max(0, listed.MaxOutput)
		// the same rule a picked model's id is held to
		picked := &ProviderKeyModel{Id: listed.Id, Name: "model", Window: 1}
		if picked.check(settings) == nil {
			listed.complete(provider, day)
			page.models = append(page.models, listed)
		}
	}
	return page, nil
}

// {id}, OpenAI's and an address's.
func providerKeyListedPlain(content json.RawMessage, day string) (*ProviderKeyListed, error) {
	item := struct {
		Id string `json:"id"`
	}{}
	err := json.Unmarshal(content, &item)
	return &ProviderKeyListed{Id: item.Id, Fit: ProviderKeyFitUnknown}, err
}

// Anthropic's.
func providerKeyListedAnthropic(content json.RawMessage, day string) (*ProviderKeyListed, error) {
	type supported struct {
		Supported bool `json:"supported"`
	}
	item := struct {
		Id             string `json:"id"`
		DisplayName    string `json:"display_name"`
		MaxInputTokens int64  `json:"max_input_tokens"`
		MaxTokens      int64  `json:"max_tokens"`
		Capabilities   struct {
			Effort     map[string]json.RawMessage `json:"effort"`
			ImageInput supported                  `json:"image_input"`
			Thinking   struct {
				Types struct {
					Adaptive supported `json:"adaptive"`
				} `json:"types"`
			} `json:"thinking"`
		} `json:"capabilities"`
	}{}
	if err := json.Unmarshal(content, &item); err != nil {
		return nil, err
	}
	listed := &ProviderKeyListed{
		Id: item.Id, Title: item.DisplayName, Window: item.MaxInputTokens, MaxOutput: item.MaxTokens,
		Images: item.Capabilities.ImageInput.Supported, Adaptive: item.Capabilities.Thinking.Types.Adaptive.Supported, Fit: ProviderKeyFitYes,
	}
	for _, effort := range inferEffortOrder {
		level := supported{}
		if raw, found := item.Capabilities.Effort[string(effort)]; found && json.Unmarshal(raw, &level) == nil && level.Supported {
			listed.Efforts = append(listed.Efforts, effort)
		}
	}
	return listed, nil
}

// Google's.
func providerKeyListedGemini(content json.RawMessage, day string) (*ProviderKeyListed, error) {
	item := struct {
		Name             string   `json:"name"`
		DisplayName      string   `json:"displayName"`
		InputTokenLimit  int64    `json:"inputTokenLimit"`
		OutputTokenLimit int64    `json:"outputTokenLimit"`
		Methods          []string `json:"supportedGenerationMethods"`
	}{}
	if err := json.Unmarshal(content, &item); err != nil {
		return nil, err
	}
	listed := &ProviderKeyListed{
		Id: strings.TrimPrefix(item.Name, "models/"), Title: item.DisplayName, Window: item.InputTokenLimit, MaxOutput: item.OutputTokenLimit,
		// it may still be one that draws or speaks: the list doesn't say
		Fit: ProviderKeyFitUnknown,
	}
	if !slices.Contains(item.Methods, "generateContent") {
		listed.Fit = ProviderKeyFitNo
	}
	return listed, nil
}

// xAI's: every price is a whole number of cents for 100 million tokens, so 1 is $0.0001 for a million.
func providerKeyListedXai(content json.RawMessage, day string) (*ProviderKeyListed, error) {
	const nanoUsdPerMillion = 100_000
	item := struct {
		Id                 string `json:"id"`
		ContextLength      int64  `json:"context_length"`
		Prompt             *int64 `json:"prompt_text_token_price"`
		Cached             *int64 `json:"cached_prompt_text_token_price"`
		Completion         *int64 `json:"completion_text_token_price"`
		PromptAbove        *int64 `json:"prompt_text_token_price_long_context"`
		CachedAbove        *int64 `json:"cached_prompt_text_token_price_long_context"`
		CompletionAbove    *int64 `json:"completion_text_token_price_long_context"`
		LongContextAbove   int64  `json:"long_context_threshold"`
		ReasoningSupported struct {
			Efforts []string `json:"reasoning_effort"`
		} `json:"capabilities"`
	}{}
	if err := json.Unmarshal(content, &item); err != nil {
		return nil, err
	}
	listed := &ProviderKeyListed{Id: item.Id, Window: item.ContextLength, Fit: ProviderKeyFitUnknown}
	for _, word := range item.ReasoningSupported.Efforts {
		if effort, err := ParseInferRequestEffort(word); err == nil && effort != "" && !slices.Contains(listed.Efforts, effort) {
			listed.Efforts = append(listed.Efforts, effort)
		}
	}
	slices.SortFunc(listed.Efforts, func(a InferEffort, b InferEffort) int {
		return slices.Index(inferEffortOrder, a) - slices.Index(inferEffortOrder, b)
	})
	valid := func(amounts ...*int64) bool {
		return !slices.ContainsFunc(amounts, func(amount *int64) bool {
			return amount == nil || *amount < 0 || 1_000_000_000_000 < *amount
		})
	}
	if valid(item.Prompt, item.Cached, item.Completion) {
		// a price of 0 for what is read afresh is a model with no price of tokens, not a free one
		if 0 < *item.Prompt && 0 < *item.Completion {
			listed.Fit = ProviderKeyFitYes
			listed.Price = &ProviderKeyPrice{
				InputNanoUsdPerMillion: *item.Prompt * nanoUsdPerMillion, CacheReadNanoUsdPerMillion: *item.Cached * nanoUsdPerMillion,
				// xAI bills what it stores as input
				CacheWriteNanoUsdPerMillion: *item.Prompt * nanoUsdPerMillion, OutputNanoUsdPerMillion: *item.Completion * nanoUsdPerMillion,
				Source: ProviderKeyPriceProvider, ReadOn: day,
			}
			// the long prices hold at the threshold itself; one that is absent or 0 falls back to the standard price
			if 1 < item.LongContextAbove {
				above := func(long *int64, standard int64) int64 {
					if !valid(long) || *long == 0 {
						return standard
					}
					return *long * nanoUsdPerMillion
				}
				input := above(item.PromptAbove, listed.Price.InputNanoUsdPerMillion)
				listed.Price.Above = &ProviderKeyPriceAbove{
					Tokens: item.LongContextAbove - 1, InputNanoUsdPerMillion: input, CacheWriteNanoUsdPerMillion: input,
					CacheReadNanoUsdPerMillion: above(item.CachedAbove, listed.Price.CacheReadNanoUsdPerMillion),
					OutputNanoUsdPerMillion:    above(item.CompletionAbove, listed.Price.OutputNanoUsdPerMillion),
				}
			}
		}
	}
	return listed, nil
}

// One set of OpenRouter's prices, each a decimal of dollars for one token; absent where it lists none.
type providerKeyOpenRouterPrices struct {
	Prompt     string `json:"prompt"`
	Completion string `json:"completion"`
	Reasoning  string `json:"internal_reasoning"`
	CacheRead  string `json:"input_cache_read"`
	CacheWrite string `json:"input_cache_write"`
	// a fixed amount for each request
	Request string `json:"request"`
}

// OpenRouter's. Its prices may hold only above a prompt's length or at some hours. A price here is for holding a limit,
// and each call's own cost comes with its answer, so a price of an hour counts at all hours where it is the higher.
func providerKeyListedOpenRouter(content json.RawMessage, day string) (*ProviderKeyListed, error) {
	item := struct {
		Id            string `json:"id"`
		Name          string `json:"name"`
		ContextLength int64  `json:"context_length"`
		Architecture  struct {
			Input  []string `json:"input_modalities"`
			Output []string `json:"output_modalities"`
		} `json:"architecture"`
		TopProvider struct {
			MaxCompletionTokens int64 `json:"max_completion_tokens"`
		} `json:"top_provider"`
		Parameters []string `json:"supported_parameters"`
		Pricing    struct {
			providerKeyOpenRouterPrices
			Overrides []struct {
				providerKeyOpenRouterPrices
				MinPromptTokens int64 `json:"min_prompt_tokens"`
			} `json:"overrides"`
		} `json:"pricing"`
	}{}
	if err := json.Unmarshal(content, &item); err != nil {
		return nil, err
	}
	listed := &ProviderKeyListed{
		Id: item.Id, Title: item.Name, Window: item.ContextLength, MaxOutput: item.TopProvider.MaxCompletionTokens,
		Images: slices.Contains(item.Architecture.Input, "image"), Fit: ProviderKeyFitNo,
	}
	if slices.Contains(item.Parameters, "tools") && (len(item.Architecture.Output) == 0 || slices.Contains(item.Architecture.Output, "text")) {
		listed.Fit = ProviderKeyFitYes
	}
	price := &ProviderKeyPrice{Source: ProviderKeyPriceProvider, ReadOn: day}
	base := &ProviderKeyPriceAbove{}
	if !item.Pricing.raise(base, true) {
		return listed, nil
	}
	above := *base
	for _, override := range item.Pricing.Overrides {
		if override.MinPromptTokens <= 1 {
			if !override.raise(base, false) {
				return listed, nil
			}
			continue
		}
		if !override.raise(&above, false) {
			return listed, nil
		}
		if above.Tokens == 0 || override.MinPromptTokens-1 < above.Tokens {
			above.Tokens = override.MinPromptTokens - 1
		}
	}
	price.InputNanoUsdPerMillion, price.CacheReadNanoUsdPerMillion = base.InputNanoUsdPerMillion, base.CacheReadNanoUsdPerMillion
	price.CacheWriteNanoUsdPerMillion, price.OutputNanoUsdPerMillion = base.CacheWriteNanoUsdPerMillion, base.OutputNanoUsdPerMillion
	if 0 < above.Tokens {
		above.InputNanoUsdPerMillion = max(above.InputNanoUsdPerMillion, base.InputNanoUsdPerMillion)
		above.CacheReadNanoUsdPerMillion = max(above.CacheReadNanoUsdPerMillion, base.CacheReadNanoUsdPerMillion)
		above.CacheWriteNanoUsdPerMillion = max(above.CacheWriteNanoUsdPerMillion, base.CacheWriteNanoUsdPerMillion)
		above.OutputNanoUsdPerMillion = max(above.OutputNanoUsdPerMillion, base.OutputNanoUsdPerMillion)
		price.Above = &above
	}
	listed.Price = price
	return listed, nil
}

// Raises prices to self's where self's are the higher. whole is the model's own set, which needs a price for what is
// read and written; an override may leave any out. False where a price is no amount, or a request costs something by
// itself, so that no count of tokens could give the cost: "price unknown".
func (self *providerKeyOpenRouterPrices) raise(prices *ProviderKeyPriceAbove, whole bool) bool {
	if request, ok := providerKeyDollarsPerToken(self.Request); self.Request != "" && (!ok || request != 0) {
		return false
	}
	raise := func(text string, amounts ...*int64) bool {
		if text == "" {
			return true
		}
		value, ok := providerKeyDollarsPerToken(text)
		for _, amount := range amounts {
			*amount = max(*amount, value)
		}
		return ok
	}
	if whole && (self.Prompt == "" || self.Completion == "") {
		return false
	}
	// where it lists no price for the cache, what is read from it or kept in it is billed as input
	input := []*int64{&prices.InputNanoUsdPerMillion}
	if self.CacheRead == "" && whole {
		input = append(input, &prices.CacheReadNanoUsdPerMillion)
	}
	if self.CacheWrite == "" && whole {
		input = append(input, &prices.CacheWriteNanoUsdPerMillion)
	}
	return raise(self.Prompt, input...) && raise(self.CacheRead, &prices.CacheReadNanoUsdPerMillion) &&
		raise(self.CacheWrite, &prices.CacheWriteNanoUsdPerMillion) &&
		raise(self.Completion, &prices.OutputNanoUsdPerMillion) && raise(self.Reasoning, &prices.OutputNanoUsdPerMillion)
}

// A decimal of dollars for one token as billionths of a dollar for a million, rounded up; false for no decimal, a
// negative one, which OpenRouter lists for a price that varies, and one no model has.
func providerKeyDollarsPerToken(text string) (int64, bool) {
	if text == "" || 32 < len(text) || strings.ContainsAny(text, "/eEpPxX_") {
		return 0, false
	}
	amount, ok := new(big.Rat).SetString(text)
	if !ok || amount.Sign() < 0 {
		return 0, false
	}
	amount.Mul(amount, new(big.Rat).SetInt64(1_000_000_000_000_000))
	whole, rest := new(big.Int).QuoRem(amount.Num(), amount.Denom(), new(big.Int))
	if rest.Sign() != 0 {
		whole.Add(whole, big.NewInt(1))
	}
	if !whole.IsInt64() {
		return 0, false
	}
	// $1,000,000 for a million tokens is past any model
	return whole.Int64(), whole.Int64() <= 1_000_000*1_000_000_000
}

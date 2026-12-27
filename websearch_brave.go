//go:build !ios_extension && !sidecar_http

// Brave Search's gateway for agents as an engine (DESIGN-COMPUTE §21.3, §21.5, decision 1498): keyless, paid by x402 v2
// at an address of Brave's own that the signed line pins, and settled only once the search ran.
//
//	endpoint  GET /res/v1/llm/context, not /res/v1/web/search: both cost the same, and this one answers what an agent
//	          reads next, the passages of each page that fit the question, where web/search answers a line or two a
//	          page and leaves the pages to be fetched. It has no safe search and seldom a date
//	query     one, of at most BraveQueryMaxCharacterCount characters and BraveQueryMaxWordCount words: the search's
//	          queries in their order, a word a query before it gave left out unless a query holds a quoted phrase. A query
//	          that no longer fits is left out whole and named in the answer's warnings. The objective isn't sent, and
//	          the tool says so before a model writes one
//	params    q, count, maximum_number_of_urls and maximum_number_of_tokens alone: never a country, a language or a
//	          location. No Authorization header, which Brave refuses beside a payment, and no key
//	answer    grounding.generic's url, title and snippets, with the date sources gives where it does. poi, map and every
//	          other member are read past
//
// Its terms let no one keep results past the use at hand, so nothing here or after it does (R-SRCH-8). Stateless, and
// safe for concurrent use.

package sidecar

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The gateway's search and its catalog kind: identifiers of its wire and of §6.3.
const (
	webSearchBravePath = "/res/v1/llm/context"
	// The one kind Brave sells, search/brave/context.
	WebSearchKindContext = "context"
)

// A date as sources gives one.
var webSearchBraveDatePattern = &lazyRegexp{expression: `^[0-9]{4}-[0-9]{2}-[0-9]{2}$`}

// See webSearchAdapter and the file header.
type webSearchBrave struct{}

// See webSearchAdapter.
func (self *webSearchBrave) Engine() string {
	return WebSearchEngineBrave
}

// See webSearchAdapter.
func (self *webSearchBrave) Name() string {
	return "Brave"
}

// See webSearchAdapter.
func (self *webSearchBrave) PinsPayee() bool {
	return true
}

// One kind whatever the mode, which is Parallel's. See webSearchAdapter.
func (self *webSearchBrave) Kind(mode string) string {
	return WebSearchKindContext
}

// One: its payee doesn't lapse, so a 402 after paying is a payment it refused. See webSearchAdapter.
func (self *webSearchBrave) AttemptMaxCount(settings *WebSearchSettings) int {
	return 1
}

// The queries as Brave's one, and the numbers of those left out (see the file header's query row).
func webSearchBraveQuery(queries []string, settings *WebSearchSettings) (string, []int) {
	quoted := strings.Contains(strings.Join(queries, " "), `"`)
	words, left, given := []string{}, []int{}, map[string]bool{}
	characters := 0
	for i, query := range queries {
		added, addedCharacters := []string{}, 0
		for _, word := range strings.Fields(query) {
			if !quoted && given[strings.ToLower(word)] {
				continue
			}
			added = append(added, word)
			addedCharacters += 1 + utf8.RuneCountInString(word)
		}
		if settings.BraveQueryMaxWordCount < len(words)+len(added) || settings.BraveQueryMaxCharacterCount < characters+addedCharacters {
			if i != 0 {
				left = append(left, i+1)
				continue
			}
			// a first query of very short words alone: as many of them as fit
			added = added[:min(len(added), settings.BraveQueryMaxWordCount)]
		}
		for _, word := range added {
			given[strings.ToLower(word)] = true
		}
		words = append(words, added...)
		characters += addedCharacters
	}
	return strings.Join(words, " "), left
}

// See webSearchAdapter.
func (self *webSearchBrave) Request(query *WebSearchQuery, mode string, settings *WebSearchSettings) (*webSearchEngineRequest, error) {
	text, left := webSearchBraveQuery(query.Queries, settings)
	request := &webSearchEngineRequest{method: http.MethodGet, path: webSearchBravePath, params: url.Values{
		"q":                        {text},
		"count":                    {strconv.Itoa(settings.BraveResultMaxCount)},
		"maximum_number_of_urls":   {strconv.Itoa(settings.BraveUrlMaxCount)},
		"maximum_number_of_tokens": {strconv.Itoa(settings.BraveTokenMaxCount)},
	}}
	if 0 < len(left) {
		numbers := []string{}
		for _, number := range left {
			numbers = append(numbers, strconv.Itoa(number))
		}
		request.warnings = append(request.warnings, fmt.Sprintf("Brave takes one query of at most %d characters and %d words, so these of yours were left out, by number: %s",
			settings.BraveQueryMaxCharacterCount, settings.BraveQueryMaxWordCount, strings.Join(numbers, ", ")))
	}
	return request, nil
}

// The gateway's answer, as its documented schema writes it.
type webSearchBraveAnswer struct {
	Grounding *struct {
		Generic []*struct {
			Url      string   `json:"url"`
			Title    string   `json:"title"`
			Snippets []string `json:"snippets"`
		} `json:"generic"`
	} `json:"grounding"`
	// By url; one that doesn't read costs its date alone.
	Sources map[string]json.RawMessage `json:"sources"`
}

// The date sources gives of url, empty for none.
func (self *webSearchBraveAnswer) date(url string) string {
	source := &struct {
		Age []string `json:"age"`
	}{}
	if raw := self.Sources[url]; raw == nil || json.Unmarshal(raw, source) != nil {
		return ""
	}
	for _, age := range source.Age {
		if webSearchBraveDatePattern.MatchString(age) {
			return age
		}
	}
	return ""
}

// The whitelist of body (see the file header's answer row): an answer that is no JSON object, or holds no grounding,
// does not read, and one with an empty list has no results. See webSearchAdapter.
func (self *webSearchBrave) Read(body []byte) (*WebSearchAnswer, error) {
	decoded := &webSearchBraveAnswer{}
	if err := json.Unmarshal(body, decoded); err != nil {
		return nil, err
	}
	if decoded.Grounding == nil {
		return nil, errors.New("no results")
	}
	answer := &WebSearchAnswer{}
	for _, result := range decoded.Grounding.Generic {
		if result == nil || !webSearchResultUrl(result.Url) {
			continue
		}
		answer.Results = append(answer.Results, &WebSearchResult{Url: result.Url, Title: result.Title,
			PublishDate: decoded.date(result.Url), Excerpts: result.Snippets})
	}
	return answer, nil
}

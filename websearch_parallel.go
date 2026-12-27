//go:build !ios_extension && !sidecar_http

// Parallel's keyless gateway as an engine (DESIGN-COMPUTE §21.3, §21.5, R-SRCH-7; SRCH-M13-02): POST /api/search, its
// JSON body objective (left out when empty), search_queries and mode alone, never session_id, advanced_settings, a
// location or a client model. Each 402 names a payee of its own, which the gateway forgets after a while, so a 402 after
// paying asks for the next attempt. Task, Responses, Extract and the MPP rail are never called.
//
// Stateless, and safe for concurrent use.

package sidecar

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

// The gateway's search: identifiers of its wire.
const webSearchParallelPath = "/api/search"

// See webSearchAdapter and the file header.
type webSearchParallel struct{}

// The search body's documented fields alone (§21.5).
type webSearchParallelBody struct {
	Objective     string   `json:"objective,omitempty"`
	SearchQueries []string `json:"search_queries"`
	Mode          string   `json:"mode"`
}

// See webSearchAdapter.
func (self *webSearchParallel) Engine() string {
	return WebSearchEngineParallel
}

// See webSearchAdapter.
func (self *webSearchParallel) Name() string {
	return "Parallel"
}

// See webSearchAdapter.
func (self *webSearchParallel) PinsPayee() bool {
	return false
}

// See webSearchAdapter.
func (self *webSearchParallel) Kind(mode string) string {
	return mode
}

// See webSearchAdapter.
func (self *webSearchParallel) AttemptMaxCount(settings *WebSearchSettings) int {
	return settings.AttemptMaxCount
}

// See webSearchAdapter.
func (self *webSearchParallel) Request(query *WebSearchQuery, mode string, settings *WebSearchSettings) (*webSearchEngineRequest, error) {
	body, err := json.Marshal(&webSearchParallelBody{Objective: query.Objective, SearchQueries: query.Queries, Mode: mode})
	if err != nil {
		return nil, err
	}
	return &webSearchEngineRequest{method: http.MethodPost, path: webSearchParallelPath, body: body}, nil
}

// The gateway's answer, as its documented schema writes it.
type webSearchParallelAnswer struct {
	SearchId  string                     `json:"search_id"`
	Results   []*webSearchParallelResult `json:"results"`
	Warnings  []json.RawMessage          `json:"warnings"`
	Usage     json.RawMessage            `json:"usage"`
	SessionId string                     `json:"session_id"`
}

// One result as the gateway's schema writes it.
type webSearchParallelResult struct {
	Url         string   `json:"url"`
	Title       string   `json:"title"`
	PublishDate *string  `json:"publish_date"`
	Excerpts    []string `json:"excerpts"`
}

// The whitelist of body: each result whose url is http or https, its title, date and excerpts; each warning's text.
// search_id, usage and session_id are read past and kept nowhere. An answer that is no JSON object, or holds no results
// list, does not read. See webSearchAdapter.
func (self *webSearchParallel) Read(body []byte) (*WebSearchAnswer, error) {
	decoded := &webSearchParallelAnswer{}
	if err := json.Unmarshal(body, decoded); err != nil {
		return nil, err
	}
	if decoded.Results == nil {
		return nil, errors.New("no results")
	}
	answer := &WebSearchAnswer{}
	for _, result := range decoded.Results {
		if result == nil || !webSearchResultUrl(result.Url) {
			continue
		}
		kept := &WebSearchResult{Url: result.Url, Title: result.Title, Excerpts: result.Excerpts}
		if result.PublishDate != nil {
			kept.PublishDate = *result.PublishDate
		}
		answer.Results = append(answer.Results, kept)
	}
	for _, raw := range decoded.Warnings {
		var text string
		if err := json.Unmarshal(raw, &text); err == nil {
			answer.Warnings = append(answer.Warnings, text)
			continue
		}
		var object struct {
			Message string `json:"message"`
		}
		if err := json.Unmarshal(raw, &object); err == nil && object.Message != "" {
			answer.Warnings = append(answer.Warnings, object.Message)
		}
	}
	return answer, nil
}

// Whether a result's url is one an answer keeps: http or https, with a host.
func webSearchResultUrl(text string) bool {
	parsed, err := url.Parse(text)
	return err == nil && (parsed.Scheme == "https" || parsed.Scheme == "http") && parsed.Host != ""
}

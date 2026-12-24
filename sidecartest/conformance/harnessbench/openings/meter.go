//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The meter stands between a harness and the provider. It alone holds the key: the harness is given a word that opens
// nothing, so no command a model runs can print the key, and no record or report can hold it. It counts the model's
// turns, holds the limit of money, reads each answer's own usage, and ends a run by refusing its next request.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// Why the meter ended a run.
const (
	// An expected skill's text was in the request, so the model had opened it.
	stopOpened = "opened"
	// The run had all its turns.
	stopTurns = "turns"
	// The check's limit of money left no room for the call.
	stopMoney = "money"
)

// What the harness under test sends as its key. The meter puts the real one in its place.
const placeholderKey = "openings-no-key"

// The error a refused request carries, which a harness prints and never tries again for long.
const refusedMessage = "this run has ended"

// The provider a check calls.
type openingProvider struct {
	base *url.URL
	key  string
	// Never follows a redirect, which could carry the key elsewhere.
	client *http.Client
}

func newOpeningProvider(base string, key string) (*openingProvider, error) {
	parsed, err := url.Parse(strings.TrimSuffix(base, "/"))
	if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Scheme != "https" && !(parsed.Scheme == "http" && parsed.Hostname() == "127.0.0.1") {
		return nil, errors.New("the provider's address isn't an https one")
	}
	return &openingProvider{base: parsed, key: key, client: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// One call a run made.
type meteredCall struct {
	Path  string      `json:"path"`
	Model string      `json:"model"`
	Bytes int         `json:"bytes"`
	Usage *modelUsage `json:"usage,omitempty"`
	Nano  nanoUsd     `json:"nano_usd"`
}

// The meter of one run.
type runMeter struct {
	settings *openingSettings
	provider *openingProvider
	price    *modelPrice
	model    string
	ledger   *moneyLedger
	// The skills whose opening ends the run, and every placed skill's text by name.
	accepted []string
	texts    map[string]string

	stateLock sync.Mutex
	turns     int
	stop      string
	stopped   chan struct{}
	calls     []*meteredCall
	// The skills whose text was in a request, in the order they came.
	reached []string
	// The skills whose name, and whose description, was in the run's first request.
	listed    map[string]bool
	described map[string]bool
	// The first request with tools, for the estimate.
	firstByteCount int
	// Whether an answer ended without its usage, which a provider's fault does.
	broken bool
	// The last call the provider refused, by its status and the kind of error it named, and whether any was answered.
	refusal  string
	answered bool

	// The requests being answered, which outlive a harness that was killed.
	answering sync.WaitGroup
}

func newRunMeter(settings *openingSettings, provider *openingProvider, pair *openingPair, price *modelPrice, ledger *moneyLedger, accepted []string, texts map[string]string) *runMeter {
	return &runMeter{
		settings:  settings,
		provider:  provider,
		price:     price,
		model:     pair.Model,
		ledger:    ledger,
		accepted:  accepted,
		texts:     texts,
		stopped:   make(chan struct{}),
		listed:    map[string]bool{},
		described: map[string]bool{},
	}
}

// The parts of a request the meter reads. The rest goes on as it came.
type meteredRequest struct {
	Model               string            `json:"model"`
	Stream              bool              `json:"stream"`
	MaxTokens           int64             `json:"max_tokens"`
	MaxOutputTokens     int64             `json:"max_output_tokens"`
	MaxCompletionTokens int64             `json:"max_completion_tokens"`
	Tools               []json.RawMessage `json:"tools"`
	Input               json.RawMessage   `json:"input"`
}

// Whether the model is given tools, so that this is a turn of the task. Codex gives its newer models theirs as an item
// of the input.
func (self *meteredRequest) hasTools() bool {
	if 0 < len(self.Tools) {
		return true
	}
	var items []struct {
		Type  string            `json:"type"`
		Tools []json.RawMessage `json:"tools"`
	}
	if json.Unmarshal(self.Input, &items) != nil {
		return false
	}
	for _, item := range items {
		if item.Type == "additional_tools" && 0 < len(item.Tools) {
			return true
		}
	}
	return false
}

func (self *meteredRequest) maxOutput() int64 {
	return max(self.MaxTokens, self.MaxOutputTokens, self.MaxCompletionTokens)
}

// Whether the provider itself is asked to search the web for one Claude Code tool's call, whose request has no other
// tool. Nothing a run asks for leaves this machine but the model's own calls, so the meter answers it.
func (self *meteredRequest) onlySearches() bool {
	if len(self.Tools) != 1 {
		return false
	}
	var tool struct {
		Type string `json:"type"`
	}
	return json.Unmarshal(self.Tools[0], &tool) == nil && strings.HasPrefix(tool.Type, "web_search")
}

// The paths a harness may call.
const (
	pathMessages  = "/v1/messages"
	pathCount     = "/v1/messages/count_tokens"
	pathResponses = "/v1/responses"
	pathChat      = "/v1/chat/completions"
)

// Ends the run, once.
func (self *runMeter) end(reason string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stop == "" {
		self.stop = reason
		close(self.stopped)
	}
}

// How the provider refused the run's calls, where it answered none of them.
func (self *runMeter) refused() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.answered {
		return ""
	}
	return self.refusal
}

// Answers one request of the harness.
func (self *runMeter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	self.answering.Add(1)
	defer self.answering.Done()
	if r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	switch r.URL.Path {
	case pathMessages, pathCount, pathResponses, pathChat:
	default:
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, self.settings.RequestByteCount))
	request := &meteredRequest{}
	if err != nil || json.Unmarshal(body, request) != nil {
		refuseRequest(w, "the request can't be read")
		return
	}
	if r.URL.Path == pathMessages && request.onlySearches() {
		answerSearch(w, request)
		return
	}
	if request.Model != self.model {
		// a harness's side call to a model with no price would be money the limit can't hold
		refuseRequest(w, "this run has one model")
		return
	}
	if r.URL.Path == pathCount {
		// counting is free, and is no turn
		self.forward(r.Context(), w, r, body)
		return
	}
	if !self.admit(body, request) {
		refuseRequest(w, refusedMessage)
		return
	}
	call, err := self.ledger.hold(self.price.most(len(body), request.maxOutput()))
	if err != nil {
		self.end(stopMoney)
		refuseRequest(w, refusedMessage)
		return
	}
	usage, refusal := self.forward(r.Context(), w, r, body)
	nano, err := self.ledger.settle(call, usage, self.price)
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if refusal != "" {
		self.refusal = refusal
		if request.hasTools() {
			// the harness sends the same request again, which is no new turn of the model
			self.turns--
		}
	} else {
		self.answered = true
	}
	self.calls = append(self.calls, &meteredCall{Path: r.URL.Path, Model: request.Model, Bytes: len(body), Usage: usage, Nano: nano})
	if usage == nil || err != nil {
		self.broken = true
	}
}

// Counts a request's turn and looks for the skills' texts in it. Answers false where the run ends instead.
func (self *runMeter) admit(body []byte, request *meteredRequest) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.stop != "" {
		return false
	}
	if !request.hasTools() {
		// a title or a summary, which no tool can follow
		return true
	}
	if self.turns == 0 {
		self.firstByteCount = len(body)
		self.readListing(body)
	}
	opened := false
	for _, name := range sidecar.SkillTextsHeld(string(body), self.texts, self.settings.Opening) {
		if !slices.Contains(self.reached, name) {
			self.reached = append(self.reached, name)
		}
	}
	for _, name := range self.accepted {
		opened = opened || slices.Contains(self.reached, name)
	}
	switch {
	case opened:
		self.stop = stopOpened
	case self.turns == self.settings.TurnCount:
		self.stop = stopTurns
	default:
		self.turns++
		return true
	}
	close(self.stopped)
	return false
}

// Notes which skills the first request lists, and which of them with their description. A harness that has more skills
// than room for them lists some by name alone, and no wording can help those. Claude Code writes the angle brackets of a
// description as &lt; and &gt;, so both sides are compared without such marks.
func (self *runMeter) readListing(body []byte) {
	text := html.UnescapeString(strings.Join(strings.Fields(requestText(body)), " "))
	for name, skill := range self.texts {
		self.listed[name] = strings.Contains(text, name)
		description := html.UnescapeString(skillDescription(skill))
		self.described[name] = description != "" && strings.Contains(text, description)
	}
}

// Every string of a request, a line each.
func requestText(body []byte) string {
	var value any
	if json.Unmarshal(body, &value) != nil {
		return ""
	}
	var text strings.Builder
	var walk func(any)
	walk = func(value any) {
		switch value := value.(type) {
		case string:
			text.WriteString(value)
			text.WriteByte('\n')
		case []any:
			for _, item := range value {
				walk(item)
			}
		case map[string]any:
			for _, key := range sortedKeys(value) {
				walk(value[key])
			}
		}
	}
	walk(value)
	return text.String()
}

// Sends the request on with the key, and gives the answer back as it comes. Answers what it used, or nil where the
// provider never said, and how the provider refused it, or nothing where it answered.
func (self *runMeter) forward(ctx context.Context, w http.ResponseWriter, r *http.Request, body []byte) (*modelUsage, string) {
	target := *self.provider.base
	target.Path = strings.TrimSuffix(target.Path, "/v1") + r.URL.Path
	target.RawQuery = r.URL.RawQuery
	// a harness that hangs up mustn't lose the usage of an answer already paid for
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), self.settings.RunTimeout)
	defer cancel()
	upstream, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		refuseRequest(w, "the provider can't be reached")
		return &modelUsage{}, "no request could be made"
	}
	for _, name := range []string{"Content-Type", "Accept", "User-Agent", "Anthropic-Version", "Anthropic-Beta", "Openai-Beta", "X-App"} {
		for _, value := range r.Header.Values(name) {
			upstream.Header.Add(name, value)
		}
	}
	if strings.HasPrefix(r.URL.Path, pathMessages) {
		upstream.Header.Set("X-Api-Key", self.provider.key)
	} else {
		upstream.Header.Set("Authorization", "Bearer "+self.provider.key)
	}
	response, err := self.provider.client.Do(upstream)
	if err != nil {
		// the error's text can hold the address, and never the key; the harness is told neither
		http.Error(w, `{"type":"error","error":{"type":"api_error","message":"the provider can't be reached"}}`, http.StatusBadGateway)
		return nil, "it can't be reached"
	}
	defer response.Body.Close()
	for _, name := range []string{"Content-Type", "Retry-After", "Request-Id", "X-Should-Retry"} {
		if value := response.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	reader := &usageReader{}
	flusher, _ := w.(http.Flusher)
	buffer := make([]byte, 32*1024)
	for {
		count, err := response.Body.Read(buffer)
		if 0 < count {
			reader.take(buffer[:count])
			if _, writeErr := w.Write(buffer[:count]); writeErr == nil && flusher != nil {
				flusher.Flush()
			}
		}
		if err != nil {
			break
		}
	}
	reader.finish()
	if 300 <= response.StatusCode {
		// a refused request isn't charged
		return &modelUsage{}, strings.TrimSpace(fmt.Sprintf("status %d %s", response.StatusCode, reader.refusal))
	}
	return reader.usage(), ""
}

// Refuses a request in words every one of the three APIs' clients reads, and that none of them waits and retries for.
func refuseRequest(w http.ResponseWriter, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Should-Retry", "false")
	w.WriteHeader(http.StatusBadRequest)
	fmt.Fprintf(w, `{"type":"error","error":{"type":"invalid_request_error","code":"run_ended","message":%q}}`, message)
}

// Answers Claude Code's search of the web without making one.
func answerSearch(w http.ResponseWriter, request *meteredRequest) {
	writeMessagesAnswer(w, request.Model, &scriptedTurn{Text: "The search returned no results."}, request.Stream, 0)
}

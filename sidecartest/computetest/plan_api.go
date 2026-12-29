// One plan API fixture for both issuer modes (CTEST-M12-08, DESIGN-COMPUTE §18
// and §30.7–§30.9). The browser plan's answers as OpenAI documents its API for a
// person's plan: its own list of models, by slug and visibility alone, functions
// in a namespace, no output limit or sampling, no system role, and a
// limit that names no reset and can end an answer it had begun. The device plan's
// takes the Responses API's usual form.

package computetest

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A model in the fixture catalog, including the rows a plan client should hide.
type FakePlanModel struct {
	Id            string `json:"id"`
	Visible       bool   `json:"visible"`
	ContextWindow int64  `json:"context_window"`
	// The reasoning efforts it lists, its default first. The browser plan's list names none, so a model of its has those of
	// the signed definition, and only one with an empty list that isn't nil is listed as taking none.
	Efforts []string `json:"efforts,omitempty"`
}

// One function call emitted by the fixture.
type FakePlanToolCall struct {
	Id        string
	Name      string
	Arguments string
	// Empty takes the one the request named.
	Namespace string
}

// One accepted Responses request, keyed by its requested model. A nonzero
// status scripts a refusal instead of a stream; Failure ends the stream with a
// refusal after what the turn wrote.
type FakePlanTurn struct {
	Model string
	// What the request's last input item must hold, so two runs calling at once
	// each take their own turns; empty takes the next request of the model.
	LastItem           string
	TextDeltas         []string
	Reasoning          string
	EncryptedReasoning string
	ToolCalls          []FakePlanToolCall
	Usage              FakeInferenceUsage
	// Ends the answer as one cut at its output limit.
	Cut    bool
	Status int
	// Zero names no reset, as the browser plan's company never does.
	ResetAt time.Time
	Failure string
	// Holds the stream after its AfterDeltas text deltas until the test releases it or the client closes.
	Stall *ScriptedStall
}

// The API's path on its host, before its endpoints'.
const fakePlanApiBase = "/v1"

// The API's host of a plan of kind.
func fakePlanApiHost(kind FakePlanKind) string {
	return "api." + string(kind) + ".plan.example"
}

// What the browser plan's Responses take: OpenAI's list of members that other calls have and a plan's do not is refused
// with every one not named here.
var fakePlanResponseMembers = []string{"model", "input", "instructions", "tools", "tool_choice", "reasoning", "include", "store", "stream"}

// FakePlanApiArgs attaches an API host to the issuer's existing test listener.
// A nil catalog starts with an unscripted models endpoint.
type FakePlanApiArgs struct {
	Issuer *FakePlanIssuer
	Models []FakePlanModel
	// Nil creates a recorder for this API alone.
	Recorder *ExitRecorder
	// A prompt cache of the provider's own (provider_cache.go): where set, each
	// response's input and cached tokens are what it reads from the bytes sent,
	// and the turn gives the output alone.
	Cache *FakePrefixCache
}

// A plan API test server. The issuer owns the listener and bearer grants.
type FakePlanApi struct {
	issuer   *FakePlanIssuer
	host     string
	recorder *ExitRecorder
	cache    *FakePrefixCache

	stateLock sync.Mutex
	models    []FakePlanModel
	turns     []FakePlanTurn
	next      uint64
	// the refusals still to come together (RefuseTogether), and what lets them go
	refusals int
	refused  chan struct{}
}

// NewFakePlanApi serves this plan's API under the same test authority as its issuer.
func NewFakePlanApi(args *FakePlanApiArgs) (*FakePlanApi, error) {
	if args == nil || args.Issuer == nil {
		return nil, fmt.Errorf("%w: the API needs its issuer", ErrFakePlanArgs)
	}
	recorder := args.Recorder
	if recorder == nil {
		recorder = &ExitRecorder{}
	}
	self := &FakePlanApi{issuer: args.Issuer, host: fakePlanApiHost(args.Issuer.kind), recorder: recorder, cache: args.Cache}
	if args.Models != nil {
		if err := self.SetModels(args.Models); err != nil {
			return nil, err
		}
	}
	server := args.Issuer.oauth.https
	server.stateLock.Lock()
	defer server.stateLock.Unlock()
	if server.hostHandlers[self.host] != nil {
		return nil, fmt.Errorf("%w: the API host is already served", ErrFakePlanArgs)
	}
	server.hostHandlers[self.host] = http.HandlerFunc(self.serveHttp)
	return self, nil
}

// Url is the base URL of the fixture's models and Responses endpoints.
func (self *FakePlanApi) Url() string {
	return "https://" + self.host + fakePlanApiBase
}

// SetModels publishes a copied catalog. An empty catalog still has a valid models response.
func (self *FakePlanApi) SetModels(models []FakePlanModel) error {
	modelIds := map[string]bool{}
	for _, model := range models {
		if model.Id == "" || model.ContextWindow < 0 || modelIds[model.Id] {
			return fmt.Errorf("%w: a model must have a unique ID and non-negative window", ErrFakePlanArgs)
		}
		modelIds[model.Id] = true
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.models = make([]FakePlanModel, 0, len(models))
	for _, model := range models {
		model.Efforts = slices.Clone(model.Efforts)
		self.models = append(self.models, model)
	}
	return nil
}

// Script appends expected Responses requests atomically, retaining its own copies.
func (self *FakePlanApi) Script(turns ...FakePlanTurn) error {
	queued := make([]FakePlanTurn, 0, len(turns))
	for _, turn := range turns {
		if turn.Model == "" {
			return fmt.Errorf("%w: every Responses turn names a requested model", ErrFakePlanArgs)
		}
		switch turn.Status {
		case 0, http.StatusUnauthorized, http.StatusForbidden:
		case http.StatusTooManyRequests:
			if turn.ResetAt.IsZero() != (self.issuer.kind == FakePlanChatGpt) {
				return fmt.Errorf("%w: the device plan's limit names its reset, and the browser plan's none", ErrFakePlanArgs)
			}
		default:
			return fmt.Errorf("%w: unsupported Responses status %d", ErrFakePlanArgs, turn.Status)
		}
		for _, call := range turn.ToolCalls {
			if call.Id == "" || call.Name == "" || !json.Valid([]byte(call.Arguments)) {
				return fmt.Errorf("%w: a function call needs an ID, name and JSON arguments", ErrFakePlanArgs)
			}
		}
		turn.TextDeltas = slices.Clone(turn.TextDeltas)
		turn.ToolCalls = slices.Clone(turn.ToolCalls)
		queued = append(queued, turn)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.turns = append(self.turns, queued...)
	return nil
}

// Remaining counts Responses requests the fixture still expects.
func (self *FakePlanApi) Remaining() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return len(self.turns)
}

// Requests returns observations from the API's recorder, which may be shared.
func (self *FakePlanApi) Requests() []FakePlanRequest {
	return self.recorder.Requests()
}

// Holds the next count requests whose token is not honored until all of them have come, then refuses
// them at once: callers that each presented a token as it lapsed, before any of them could renew it.
func (self *FakePlanApi) RefuseTogether(count int) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if count < 1 || self.refusals != 0 {
		return fmt.Errorf("%w: refusals come together one group at a time", ErrFakePlanArgs)
	}
	self.refusals, self.refused = count, make(chan struct{})
	return nil
}

// Waits for the group's other requests, or for the end of this one.
func (self *FakePlanApi) awaitRefusals(ctx context.Context) {
	refused := func() chan struct{} {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.refusals == 0 {
			return nil
		}
		self.refusals--
		if self.refusals == 0 {
			close(self.refused)
		}
		return self.refused
	}()
	if refused == nil {
		return
	}
	select {
	case <-refused:
	case <-ctx.Done():
	}
}

func (self *FakePlanApi) serveHttp(w http.ResponseWriter, incoming *http.Request) {
	now := self.issuer.oauth.now()
	request, body := self.recorder.read(w, incoming, now, self.issuer.settings.BodyMaxByteCount)
	if request == nil {
		return
	}
	models := request.Method == http.MethodGet && request.URL.Path == "/v1/models"
	responses := request.Method == http.MethodPost && request.URL.Path == "/v1/responses"
	if !models && !responses {
		fakePlanApiError(w, http.StatusNotFound, "unscripted", ErrFakePlanUnscripted.Error())
		return
	}
	auth := strings.Fields(request.Header.Get("Authorization"))
	if len(request.Header.Values("Authorization")) != 1 || len(auth) != 2 ||
		!strings.EqualFold(auth[0], "bearer") || !self.issuer.CheckAccessToken(auth[1]) {
		self.awaitRefusals(incoming.Context())
		fakePlanApiError(w, http.StatusUnauthorized, FakeOauthInvalidToken, "computetest: the plan token is not active")
		return
	}
	if models {
		self.serveModels(w)
		return
	}
	self.serveResponses(incoming.Context(), w, body, now)
}

func (self *FakePlanApi) serveModels(w http.ResponseWriter) {
	self.stateLock.Lock()
	models := self.models
	self.stateLock.Unlock()
	if models == nil {
		fakePlanApiError(w, http.StatusInternalServerError, "unscripted", ErrFakePlanUnscripted.Error())
		return
	}
	if self.issuer.kind == FakePlanChatGpt {
		listed := []map[string]any{}
		for _, model := range models {
			visibility := "list"
			if !model.Visible {
				visibility = "hide"
			}
			row := map[string]any{"slug": model.Id, "display_name": model.Id, "visibility": visibility}
			if model.Efforts != nil && len(model.Efforts) == 0 {
				row["efforts"] = model.Efforts
			}
			listed = append(listed, row)
		}
		fakeOauthWriteJson(w, http.StatusOK, map[string]any{"models": listed})
		return
	}
	fakeOauthWriteJson(w, http.StatusOK, map[string]any{"object": "list", "data": models})
}

// What the browser plan does not take of a Responses request, and the one namespace its functions stand in; both empty
// for a request with no function that it takes.
func FakePlanResponseFault(raw []byte) (string, string) {
	members := map[string]json.RawMessage{}
	if json.Unmarshal(raw, &members) != nil {
		return "", "a request is an object"
	}
	for name := range members {
		if !slices.Contains(fakePlanResponseMembers, name) {
			return "", "a plan's call takes no " + name
		}
	}
	request := struct {
		Input []struct {
			Type      string `json:"type"`
			Role      string `json:"role"`
			Namespace string `json:"namespace"`
		} `json:"input"`
		Tools []struct {
			Type  string `json:"type"`
			Name  string `json:"name"`
			Tools []struct {
				Type string `json:"type"`
			} `json:"tools"`
		} `json:"tools"`
	}{}
	if json.Unmarshal(raw, &request) != nil {
		return "", "an input is a list of items"
	}
	for _, item := range request.Input {
		if item.Role == "system" {
			return "", "system text goes in instructions or a developer message"
		}
		if item.Type == "function_call" && item.Namespace == "" {
			return "", "a function's call names its namespace"
		}
	}
	namespace := ""
	for _, tool := range request.Tools {
		if tool.Type != "namespace" || tool.Name == "" || namespace != "" || len(tool.Tools) == 0 {
			return "", "functions stand in one namespace"
		}
		namespace = tool.Name
		for _, function := range tool.Tools {
			if function.Type != "function" {
				return "", "a namespace holds functions"
			}
		}
	}
	return namespace, ""
}

func (self *FakePlanApi) serveResponses(ctx context.Context, w http.ResponseWriter, raw []byte, now time.Time) {
	request := struct {
		Model  string `json:"model"`
		Store  *bool  `json:"store"`
		Stream bool   `json:"stream"`
		// Each item as sent, whatever its shape.
		Input fakePlanInput `json:"input"`
		Tools []struct {
			Type string `json:"type"`
		} `json:"tools"`
	}{}
	if json.Unmarshal(raw, &request) != nil || request.Model == "" || request.Store == nil || *request.Store || !request.Stream {
		fakePlanApiError(w, http.StatusBadRequest, FakeOauthInvalidRequest, "computetest: Responses requires a model, store=false and stream=true")
		return
	}
	namespace := ""
	if self.issuer.kind == FakePlanChatGpt {
		fault := ""
		if namespace, fault = FakePlanResponseFault(raw); fault != "" {
			fakePlanApiError(w, http.StatusBadRequest, FakeOauthInvalidRequest, "computetest: "+fault)
			return
		}
	} else {
		for _, tool := range request.Tools {
			if tool.Type != "function" {
				fakePlanApiError(w, http.StatusBadRequest, FakeOauthInvalidRequest, "computetest: plan tools must be functions")
				return
			}
		}
	}
	last := json.RawMessage{}
	if len(request.Input) > 0 {
		last = request.Input[len(request.Input)-1]
	}
	turn, sequence, ok := self.take(request.Model, last)
	if !ok {
		fakePlanApiError(w, http.StatusInternalServerError, "unscripted", ErrFakePlanUnscripted.Error())
		return
	}
	switch turn.Status {
	case http.StatusUnauthorized:
		fakePlanApiError(w, turn.Status, FakeOauthInvalidToken, "computetest: provider refused the plan token")
	case http.StatusForbidden:
		fakePlanApiError(w, turn.Status, FakePlanNotAllowed, "computetest: provider refused the plan tier")
	case http.StatusTooManyRequests:
		if turn.ResetAt.IsZero() {
			fakePlanApiError(w, turn.Status, FakePlanLimit, "computetest: plan limit reached")
			return
		}
		wait := max(0, turn.ResetAt.Sub(now))
		seconds := int64(wait / time.Second)
		if wait%time.Second != 0 {
			seconds++
		}
		w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
		fakeOauthWriteJson(w, turn.Status, map[string]any{"error": map[string]any{
			"code": FakePlanLimit, "message": "computetest: plan limit reached", "reset_at": turn.ResetAt.Unix(),
		}})
	default:
		if self.cache != nil {
			cached, err := self.cache.Observe(FakePrefixCacheKey{Account: string(self.issuer.kind)}, raw)
			if err != nil {
				fakePlanApiError(w, http.StatusBadRequest, FakeOauthInvalidRequest, err.Error())
				return
			}
			turn.Usage.InputTokens = uint64(cached.InputTokenCount)
			turn.Usage.CachedInputTokens = uint64(cached.ReadTokenCount)
		}
		stream := &fakePlanResponseStream{
			writer: w, id: "resp_fixture_" + strconv.FormatUint(sequence, 10), created: now,
			output: []map[string]any{}, namespace: namespace, ctx: ctx, stall: turn.Stall,
		}
		stream.write(turn)
	}
}

// The first turn left whose LastItem the request's last input item holds. A turn
// that names none is next in line for every request, so nothing passes it.
func (self *FakePlanApi) take(model string, last []byte) (FakePlanTurn, uint64, bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for i, turn := range self.turns {
		if turn.LastItem != "" && !bytes.Contains(last, []byte(turn.LastItem)) {
			continue
		}
		if turn.Model != model {
			break
		}
		self.turns = slices.Delete(self.turns, i, i+1)
		self.next++
		return turn, self.next, true
	}
	return FakePlanTurn{}, 0, false
}

// A request's input as its items. The API also takes one text, which is no list.
type fakePlanInput []json.RawMessage

// Keeps the items as sent, none for an input that is one text.
func (self *fakePlanInput) UnmarshalJSON(data []byte) error {
	items := []json.RawMessage{}
	if json.Unmarshal(data, &items) == nil {
		*self = items
	}
	return nil
}

func fakePlanApiError(w http.ResponseWriter, status int, code string, message string) {
	fakeOauthWriteJson(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}

// One Responses stream, with stable event and item order.
type fakePlanResponseStream struct {
	writer   http.ResponseWriter
	id       string
	created  time.Time
	sequence int
	output   []map[string]any
	// what a function's call names it in; empty for none
	namespace string
	ctx       context.Context
	stall     *ScriptedStall
	err       error
}

func (self *fakePlanResponseStream) frame(kind string, data map[string]any) {
	if self.err != nil {
		return
	}
	data["type"], data["sequence_number"] = kind, self.sequence
	self.sequence++
	encoded, err := json.Marshal(data)
	if err != nil {
		self.err = err
		return
	}
	_, self.err = fmt.Fprintf(self.writer, "event: %s\ndata: %s\n\n", kind, encoded)
	if flush, ok := self.writer.(http.Flusher); ok && self.err == nil {
		flush.Flush()
	}
}

func (self *fakePlanResponseStream) write(turn FakePlanTurn) {
	self.writer.Header().Set("Content-Type", "text/event-stream")
	response := map[string]any{
		"id": self.id, "object": "response", "created_at": self.created.Unix(),
		"model": turn.Model, "status": "in_progress", "output": self.output, "store": false,
	}
	self.frame("response.created", map[string]any{"response": response})
	self.frame("response.in_progress", map[string]any{"response": response})
	if turn.Reasoning != "" || turn.EncryptedReasoning != "" {
		self.reasoning(turn.Reasoning, turn.EncryptedReasoning)
	}
	if len(turn.TextDeltas) != 0 {
		self.text(turn.TextDeltas)
	}
	for _, call := range turn.ToolCalls {
		self.tool(call)
	}
	if turn.Failure != "" {
		response["status"] = "failed"
		response["error"] = map[string]string{"code": turn.Failure, "message": "computetest: the answer ended"}
		self.frame("response.failed", map[string]any{"response": response})
		return
	}
	response["status"], response["output"] = "completed", self.output
	usage := turn.Usage
	response["usage"] = map[string]any{
		"input_tokens": usage.InputTokens, "output_tokens": usage.OutputTokens,
		"total_tokens":          usage.InputTokens + usage.OutputTokens,
		"input_tokens_details":  map[string]uint64{"cached_tokens": usage.CachedInputTokens},
		"output_tokens_details": map[string]uint64{"reasoning_tokens": usage.ReasoningTokens},
	}
	if turn.Cut {
		response["status"], response["incomplete_details"] = "incomplete", map[string]string{"reason": "max_output_tokens"}
		self.frame("response.incomplete", map[string]any{"response": response})
		return
	}
	self.frame("response.completed", map[string]any{"response": response})
}

func (self *fakePlanResponseStream) startItem(item map[string]any) {
	item["status"] = "in_progress"
	self.frame("response.output_item.added", map[string]any{"output_index": len(self.output), "item": item})
}

func (self *fakePlanResponseStream) finishItem(item map[string]any) {
	item["status"] = "completed"
	self.frame("response.output_item.done", map[string]any{"output_index": len(self.output), "item": item})
	self.output = append(self.output, item)
}

func (self *fakePlanResponseStream) reasoning(text string, encrypted string) {
	id := "rs_" + self.id
	item := map[string]any{"id": id, "type": "reasoning", "summary": []any{}}
	self.startItem(item)
	if text != "" {
		part := map[string]string{"type": "summary_text", "text": ""}
		self.frame("response.reasoning_summary_part.added", map[string]any{
			"item_id": id, "output_index": len(self.output), "summary_index": 0, "part": part,
		})
		self.frame("response.reasoning_summary_text.delta", map[string]any{
			"item_id": id, "output_index": len(self.output), "summary_index": 0, "delta": text,
		})
		self.frame("response.reasoning_summary_text.done", map[string]any{
			"item_id": id, "output_index": len(self.output), "summary_index": 0, "text": text,
		})
		part["text"] = text
		self.frame("response.reasoning_summary_part.done", map[string]any{
			"item_id": id, "output_index": len(self.output), "summary_index": 0, "part": part,
		})
		item["summary"] = []any{part}
	}
	if encrypted != "" {
		item["encrypted_content"] = encrypted
	}
	self.finishItem(item)
}

func (self *fakePlanResponseStream) text(deltas []string) {
	id := "msg_" + self.id
	item := map[string]any{"id": id, "type": "message", "role": "assistant", "content": []any{}}
	self.startItem(item)
	part := map[string]any{"type": "output_text", "text": "", "annotations": []any{}, "logprobs": []any{}}
	self.frame("response.content_part.added", map[string]any{
		"item_id": id, "output_index": len(self.output), "content_index": 0, "part": part,
	})
	for index, delta := range deltas {
		if self.stall != nil && self.err == nil && index == self.stall.AfterDeltas {
			self.err = self.stall.hold(self.ctx)
		}
		self.frame("response.output_text.delta", map[string]any{
			"item_id": id, "output_index": len(self.output), "content_index": 0, "delta": delta, "logprobs": []any{},
		})
	}
	text := strings.Join(deltas, "")
	self.frame("response.output_text.done", map[string]any{
		"item_id": id, "output_index": len(self.output), "content_index": 0, "text": text, "logprobs": []any{},
	})
	part["text"] = text
	self.frame("response.content_part.done", map[string]any{
		"item_id": id, "output_index": len(self.output), "content_index": 0, "part": part,
	})
	item["content"] = []any{part}
	self.finishItem(item)
}

func (self *fakePlanResponseStream) tool(call FakePlanToolCall) {
	id := "fc_" + self.id + "_" + strconv.Itoa(len(self.output))
	item := map[string]any{
		"id": id, "type": "function_call", "call_id": call.Id, "name": call.Name, "arguments": "",
	}
	if namespace := cmp.Or(call.Namespace, self.namespace); namespace != "" {
		item["namespace"] = namespace
	}
	self.startItem(item)
	self.frame("response.function_call_arguments.delta", map[string]any{
		"item_id": id, "output_index": len(self.output), "delta": call.Arguments,
	})
	self.frame("response.function_call_arguments.done", map[string]any{
		"item_id": id, "output_index": len(self.output), "arguments": call.Arguments,
	})
	item["arguments"] = call.Arguments
	self.finishItem(item)
}

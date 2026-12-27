//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What sidecar's Harness runs on in a check: a router that sends each call to the meter as a chat completion, a journal
// and a run store in memory.

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/urnetwork/sidecar"
)

// The name the Harness knows the model under test by, which its prompt may show and which says nothing of a test.
const (
	chatModelProvider = "open"
	chatModel         = "model"
	chatModelName     = chatModelProvider + "-" + chatModel
)

// Sends the Harness's calls to one model behind a chat completions API.
type chatRouter struct {
	base  string
	model string
}

var _ sidecar.InferRouter = (*chatRouter)(nil)

// One model that calls tools. Its price isn't the Harness's to know here: the meter holds the money.
func (self *chatRouter) Catalog(context.Context) (*sidecar.InferCatalog, error) {
	return sidecar.NewInferCatalog([]*sidecar.InferCatalogEntry{{
		Provider:         chatModelProvider,
		Model:            chatModel,
		Kind:             sidecar.InferCatalogKindTee,
		Label:            sidecar.ComputeLabelA1,
		Efforts:          []sidecar.InferEffort{sidecar.InferEffortOff},
		DefaultEffort:    sidecar.InferEffortOff,
		ContextWindow:    128 * 1024,
		MaxOutput:        16 * 1024,
		Tools:            true,
		StructuredOutput: true,
		Modalities:       []sidecar.InferModality{sidecar.InferModalityText},
		Remote:           &sidecar.InferRemoteModel{ProviderModelId: self.model},
	}}, sidecar.DefaultInferSettings())
}

func (self *chatRouter) Check(context.Context, *sidecar.InferRequest) error {
	return nil
}

// The request as a chat completion.
func (self *chatRouter) body(request *sidecar.InferRequest) ([]byte, error) {
	messages := []any{}
	for _, message := range request.Messages {
		fields := map[string]any{"role": string(message.Role)}
		parts := []any{}
		plain := true
		for _, part := range message.Parts {
			if part.Kind == sidecar.InferPartText {
				parts = append(parts, map[string]any{"type": "text", "text": part.Text})
				continue
			}
			plain = false
			parts = append(parts, map[string]any{"type": "image_url", "image_url": map[string]any{
				"url": "data:" + part.MediaType + ";base64," + base64.StdEncoding.EncodeToString(part.Data)}})
		}
		if plain {
			fields["content"] = message.Text()
		} else {
			fields["content"] = parts
		}
		calls := []any{}
		for _, call := range message.ToolCalls {
			calls = append(calls, map[string]any{"id": call.Id, "type": "function", "function": map[string]any{"name": call.Name, "arguments": call.Arguments}})
		}
		if 0 < len(calls) {
			fields["tool_calls"] = calls
		}
		if message.ToolCallId != "" {
			fields["tool_call_id"] = message.ToolCallId
		}
		messages = append(messages, fields)
	}
	body := map[string]any{"model": self.model, "messages": messages, "stream": true, "stream_options": map[string]any{"include_usage": true}}
	if 0 < request.MaxOutput {
		body["max_tokens"] = request.MaxOutput
	}
	tools := []any{}
	for _, tool := range request.Tools {
		tools = append(tools, map[string]any{"type": "function", "function": map[string]any{
			"name": tool.Name, "description": tool.Description, "parameters": tool.Schema}})
	}
	if 0 < len(tools) {
		body["tools"] = tools
	}
	return json.Marshal(body)
}

// Sends one call, and gives its answer as the Harness reads one.
func (self *chatRouter) Infer(ctx context.Context, request *sidecar.InferRequest) (<-chan *sidecar.InferEvent, error) {
	body, err := self.body(request)
	if err != nil {
		return nil, err
	}
	call, err := http.NewRequestWithContext(ctx, http.MethodPost, self.base+pathChat, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	call.Header.Set("Content-Type", "application/json")
	call.Header.Set("Authorization", "Bearer "+placeholderKey)
	response, err := http.DefaultClient.Do(call)
	if err != nil {
		return nil, &sidecar.InferError{Code: sidecar.InferErrorEngineFailed, Message: "the model can't be reached", Model: request.Model}
	}
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, response.Body)
		response.Body.Close()
		return nil, &sidecar.InferError{Code: sidecar.InferErrorModelRefused, Message: fmt.Sprintf("the model answered status %d", response.StatusCode), Model: request.Model}
	}
	events := make(chan *sidecar.InferEvent)
	go func() {
		defer close(events)
		defer response.Body.Close()
		send := func(event *sidecar.InferEvent) bool {
			select {
			case events <- event:
				return true
			case <-ctx.Done():
				return false
			}
		}
		if err := readChatStream(response.Body, send); err != nil {
			send(&sidecar.InferEvent{Kind: sidecar.InferEventError, Error: &sidecar.InferError{Code: sidecar.InferErrorEngineFailed, Message: err.Error(), Model: request.Model}})
		}
	}()
	return events, nil
}

var errChatCut = errors.New("the model's answer was cut")

// Reads a streamed chat completion into the Harness's events.
func readChatStream(stream io.Reader, send func(*sidecar.InferEvent) bool) error {
	if !send(&sidecar.InferEvent{Kind: sidecar.InferEventStart}) {
		return nil
	}
	var calls []*sidecar.InferToolCall
	var usage *sidecar.InferUsage
	finished := false
	scanner := bufio.NewScanner(stream)
	scanner.Buffer(nil, int(defaultOpeningSettings().RequestByteCount))
	for scanner.Scan() {
		data, isData := strings.CutPrefix(scanner.Text(), "data:")
		data = strings.TrimSpace(data)
		if !isData || data == "" {
			continue
		}
		if data == "[DONE]" {
			break
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					Content          string `json:"content"`
					Reasoning        string `json:"reasoning"`
					ReasoningContent string `json:"reasoning_content"`
					ToolCalls        []struct {
						Index    int    `json:"index"`
						Id       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens     uint64 `json:"prompt_tokens"`
				CompletionTokens uint64 `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			return errChatCut
		}
		if chunk.Usage != nil {
			usage = &sidecar.InferUsage{InputTokens: chunk.Usage.PromptTokens, OutputTokens: chunk.Usage.CompletionTokens}
		}
		if len(chunk.Choices) == 0 {
			continue
		}
		choice := chunk.Choices[0]
		finished = finished || choice.FinishReason != nil
		if reasoning := choice.Delta.Reasoning + choice.Delta.ReasoningContent; reasoning != "" &&
			!send(&sidecar.InferEvent{Kind: sidecar.InferEventReasoning, Text: reasoning}) {
			return nil
		}
		if choice.Delta.Content != "" && !send(&sidecar.InferEvent{Kind: sidecar.InferEventText, Text: choice.Delta.Content}) {
			return nil
		}
		for _, part := range choice.Delta.ToolCalls {
			if part.Index < 0 || len(calls) < part.Index {
				return errChatCut
			}
			if part.Index == len(calls) {
				calls = append(calls, &sidecar.InferToolCall{Id: part.Id, Name: part.Function.Name})
				if !send(&sidecar.InferEvent{Kind: sidecar.InferEventToolCallStart, ToolCall: &sidecar.InferToolCall{Id: part.Id, Name: part.Function.Name}}) {
					return nil
				}
			}
			call := calls[part.Index]
			call.Arguments += part.Function.Arguments
			if part.Function.Arguments != "" && !send(&sidecar.InferEvent{Kind: sidecar.InferEventToolCallArgs,
				ToolCall: &sidecar.InferToolCall{Id: call.Id, Arguments: part.Function.Arguments}}) {
				return nil
			}
		}
	}
	if scanner.Err() != nil || !finished {
		return errChatCut
	}
	for _, call := range calls {
		if !send(&sidecar.InferEvent{Kind: sidecar.InferEventToolCallEnd, ToolCall: call}) {
			return nil
		}
	}
	if usage != nil && !send(&sidecar.InferEvent{Kind: sidecar.InferEventUsage, Usage: usage}) {
		return nil
	}
	send(&sidecar.InferEvent{Kind: sidecar.InferEventEnd})
	return nil
}

// A Harness's journal in memory: each node with the item the release's renderer reads.
type memoryJournal struct {
	stateLock  sync.Mutex
	runIdNodes map[sidecar.Id]map[string]*memoryNode
}

// One node: its parent's key, and what the renderer uses.
type memoryNode struct {
	parentKey string
	render    *sidecar.SessionRenderNode
}

func newMemoryJournal() *memoryJournal {
	return &memoryJournal{runIdNodes: map[sidecar.Id]map[string]*memoryNode{}}
}

func (self *memoryJournal) Journal(_ context.Context, node *sidecar.HarnessJournalNode) error {
	_, sessionNode, err := sidecar.SessionNodeOfHarness(node, nil)
	if err != nil {
		return err
	}
	item, err := sidecar.CanonicalJson(sessionNode.Item)
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	nodes := self.runIdNodes[node.RunId]
	if nodes == nil {
		nodes = map[string]*memoryNode{}
		self.runIdNodes[node.RunId] = nodes
	}
	nodes[sessionNode.Key] = &memoryNode{
		parentKey: sessionNode.ParentKey,
		render:    &sidecar.SessionRenderNode{NodeId: sidecar.NewId(), Type: sessionNode.Type, Item: item},
	}
	return nil
}

// The call's request, rendered as the release renders it, from the path that ends at the call's input.
func (self *memoryJournal) Render(_ context.Context, args *sidecar.HarnessRenderArgs) (*sidecar.InferRequest, error) {
	renderer, err := sidecar.SessionRendererOf(sidecar.SessionRendererHarness3)
	if err != nil {
		return nil, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	nodes := self.runIdNodes[args.RunId]
	var path []*sidecar.SessionRenderNode
	for key := args.InputNodeId; key != ""; key = nodes[key].parentKey {
		if nodes[key] == nil {
			return nil, errors.New("a node isn't journaled")
		}
		path = append(path, nodes[key].render)
	}
	slices.Reverse(path)
	var systemNodeId *sidecar.Id
	if args.SystemNodeId != "" {
		if nodes[args.SystemNodeId] == nil {
			return nil, errors.New("the system node isn't journaled")
		}
		systemNodeId = &nodes[args.SystemNodeId].render.NodeId
	}
	input, err := renderer.Context(path, systemNodeId, func(nodeId sidecar.Id) (*sidecar.SessionRenderNode, bool) {
		for _, node := range nodes {
			if node.render.NodeId == nodeId {
				return node.render, true
			}
		}
		return nil, false
	})
	if err != nil {
		return nil, err
	}
	params := map[string]any{"model": args.Model}
	if 0 < args.MaxOutput {
		params["max_output"] = args.MaxOutput
	}
	encoded, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	if input.Params, err = sidecar.CanonicalJson(encoded); err != nil {
		return nil, err
	}
	return sidecar.SessionRenderRequest(renderer, input)
}

func (self *memoryJournal) TurnEnd(context.Context, sidecar.Id) error {
	return nil
}

// A Harness's runs in memory.
type memoryRuns struct {
	stateLock sync.Mutex
	runs      map[sidecar.Id]*sidecar.RunFile
}

var errNoRun = errors.New("no such run")

func newMemoryRuns() *memoryRuns {
	return &memoryRuns{runs: map[sidecar.Id]*sidecar.RunFile{}}
}

func (self *memoryRuns) Create(_ context.Context, run *sidecar.RunFile) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := *run
	self.runs[run.RunId] = &kept
	return nil
}

func (self *memoryRuns) Get(runId sidecar.Id) (*sidecar.RunFile, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runs[runId]
	if run == nil {
		return nil, errNoRun
	}
	kept := *run
	return &kept, nil
}

func (self *memoryRuns) Taint(_ context.Context, runId sidecar.Id, reason sidecar.RunTaintReason) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runs[runId]
	if run == nil {
		return errNoRun
	}
	run.Tainted = true
	if !slices.Contains(run.TaintReasons, reason) {
		run.TaintReasons = append(run.TaintReasons, reason)
	}
	return nil
}

func (self *memoryRuns) Tainted(runId sidecar.Id) bool {
	run, err := self.Get(runId)
	return err != nil || run.Tainted
}

func (self *memoryRuns) TaintReasons(runId sidecar.Id) []sidecar.RunTaintReason {
	run, err := self.Get(runId)
	if err != nil {
		return nil
	}
	return slices.Clone(run.TaintReasons)
}

func (self *memoryRuns) Mark(_ context.Context, runId sidecar.Id, mark string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runs[runId]
	if run == nil {
		return errNoRun
	}
	if !slices.Contains(run.Marks, mark) {
		run.Marks = append(run.Marks, mark)
	}
	return nil
}

func (self *memoryRuns) Marks(runId sidecar.Id) ([]string, error) {
	run, err := self.Get(runId)
	if err != nil {
		return nil, err
	}
	return slices.Clone(run.Marks), nil
}

func (self *memoryRuns) FlagAuto(_ context.Context, runId sidecar.Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runs[runId]
	if run == nil {
		return errNoRun
	}
	run.AutoFlagged = true
	return nil
}

func (self *memoryRuns) AutoFlagged(runId sidecar.Id) (bool, error) {
	run, err := self.Get(runId)
	if err != nil {
		return true, err
	}
	return run.AutoFlagged, nil
}

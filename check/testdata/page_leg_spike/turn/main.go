// §18.10's size spike's tool-using turn on the sidecar_page leg (HARN-M13-01): the root's Harness, as ur.io's page
// Worker links it, runs one prompt whose model call names a tool, the tool's result, and a second call that answers,
// then prints what the Go heap holds as JSON on stdout. check/page_leg_spike_test.go builds it GOOS=js -tags
// sidecar_page and runs it in Node, which reports the wasm module's linear memory once it exits.
//
// The model is scripted, so the turn spends nothing and dials nothing. Its journal projects the tool offered by the
// run's system message. The tool answers with turnNoteByteCount bytes in the browser's in-memory workspace. This
// program lives under testdata and ships nowhere.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// The spike's fixed inputs.
const (
	turnModel    = "engy-glm-5.2-high"
	turnToolName = "read_note"
	// what the tool answers, about a page of text
	turnNoteByteCount = 4 * 1024
	// how long the turn may take before the program gives up
	turnTimeout = 2 * time.Minute
)

// What the program prints.
type turnReport struct {
	Events             []string `json:"events"`
	ToolCalls          int      `json:"tool_calls"`
	ModelCalls         int      `json:"model_calls"`
	HeapInUseByteCount uint64   `json:"heap_in_use_byte_count"`
	HeapSysByteCount   uint64   `json:"heap_sys_byte_count"`
	SysByteCount       uint64   `json:"sys_byte_count"`
}

// The scripted model: the first call names the tool, the second answers in text.
type turnRouter struct {
	catalog *sidecar.InferCatalog

	stateLock sync.Mutex
	calls     int
}

func (self *turnRouter) Catalog(ctx context.Context) (*sidecar.InferCatalog, error) {
	return self.catalog, nil
}

func (self *turnRouter) Check(ctx context.Context, request *sidecar.InferRequest) error {
	return nil
}

func (self *turnRouter) Infer(ctx context.Context, request *sidecar.InferRequest) (<-chan *sidecar.InferEvent, error) {
	call := func() int {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.calls += 1
		return self.calls
	}()
	events := []*sidecar.InferEvent{{Kind: sidecar.InferEventStart}}
	if call == 1 {
		toolCall := &sidecar.InferToolCall{Id: "call-1", Name: turnToolName, Arguments: `{"name":"spike"}`}
		events = append(events,
			&sidecar.InferEvent{Kind: sidecar.InferEventToolCallStart, ToolCall: &sidecar.InferToolCall{Id: toolCall.Id, Name: toolCall.Name}},
			&sidecar.InferEvent{Kind: sidecar.InferEventToolCallArgs, ToolCall: &sidecar.InferToolCall{Id: toolCall.Id, Arguments: toolCall.Arguments}},
			&sidecar.InferEvent{Kind: sidecar.InferEventToolCallEnd, ToolCall: toolCall})
	} else {
		events = append(events, &sidecar.InferEvent{Kind: sidecar.InferEventText, Text: "The note says what the spike wrote."})
	}
	events = append(events,
		&sidecar.InferEvent{Kind: sidecar.InferEventUsage, Usage: &sidecar.InferUsage{InputTokens: 200, OutputTokens: 20}},
		&sidecar.InferEvent{Kind: sidecar.InferEventEnd})
	out := make(chan *sidecar.InferEvent, len(events))
	for _, event := range events {
		out <- event
	}
	close(out)
	return out, nil
}

// Hold the journal in memory and render the tools the run actually offered.
type turnJournal struct {
	stateLock sync.Mutex
	nodes     []*sidecar.HarnessJournalNode
}

func (self *turnJournal) Journal(ctx context.Context, node *sidecar.HarnessJournalNode) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.nodes = append(self.nodes, node)
	return nil
}

func (self *turnJournal) Render(ctx context.Context, args *sidecar.HarnessRenderArgs) (*sidecar.InferRequest, error) {
	request := &sidecar.InferRequest{Model: args.Model, MaxOutput: args.MaxOutput}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for _, node := range self.nodes {
		if node.RunId != args.RunId || node.Entry.Type() != sidecar.HarnessPiEntryMessage {
			continue
		}
		message := node.Entry.Message()
		if message.Role() != sidecar.HarnessPiRoleSystem {
			continue
		}
		if data := message.Field("toolsAdded"); data != nil {
			var tools []*sidecar.HarnessPiTool
			if err := json.Unmarshal(data, &tools); err != nil {
				return nil, err
			}
			for _, tool := range tools {
				request.Tools = append(request.Tools, &sidecar.InferTool{Name: tool.Name, Description: tool.Description, Schema: tool.Parameters})
			}
		}
	}
	return request, nil
}

func (self *turnJournal) TurnEnd(ctx context.Context, runId sidecar.Id) error {
	return nil
}

// The skill: a fixed text, and the name asked.
type turnSkill struct{}

func (self *turnSkill) Text(profile sidecar.HarnessProfile) (string, error) {
	return "You are an agent of the person's network.", nil
}

func (self *turnSkill) Register(ctx context.Context, registration *sidecar.HarnessAgentRegistration) (string, error) {
	return "spike", nil
}

// The run store: a map.
type turnRuns struct {
	stateLock sync.Mutex
	runs      map[sidecar.Id]*sidecar.RunFile
	marks     map[sidecar.Id][]string
	taints    map[sidecar.Id][]sidecar.RunTaintReason
	flags     map[sidecar.Id]bool
}

func (self *turnRuns) Create(ctx context.Context, run *sidecar.RunFile) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.runs[run.RunId] = run
	return nil
}

func (self *turnRuns) Get(runId sidecar.Id) (*sidecar.RunFile, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run, ok := self.runs[runId]
	if !ok {
		return nil, errors.New("no such run")
	}
	return run, nil
}

func (self *turnRuns) Taint(ctx context.Context, runId sidecar.Id, reason sidecar.RunTaintReason) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.taints[runId] = append(self.taints[runId], reason)
	return nil
}

func (self *turnRuns) Tainted(runId sidecar.Id) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return 0 < len(self.taints[runId])
}

func (self *turnRuns) TaintReasons(runId sidecar.Id) []sidecar.RunTaintReason {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]sidecar.RunTaintReason{}, self.taints[runId]...)
}

func (self *turnRuns) Mark(ctx context.Context, runId sidecar.Id, mark string) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.marks[runId] = append(self.marks[runId], mark)
	return nil
}

func (self *turnRuns) Marks(runId sidecar.Id) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return append([]string{}, self.marks[runId]...), nil
}

func (self *turnRuns) FlagAuto(ctx context.Context, runId sidecar.Id) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.flags[runId] = true
	return nil
}

func (self *turnRuns) AutoFlagged(runId sidecar.Id) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.flags[runId], nil
}

// The tool: a note of turnNoteByteCount bytes.
type turnTool struct {
	stateLock sync.Mutex
	calls     int
}

func (self *turnTool) Name() string        { return turnToolName }
func (self *turnTool) Description() string { return "Reads the spike's note." }
func (self *turnTool) Schema() []byte {
	return []byte(`{"type":"object","properties":{"name":{"type":"string"}},"required":["name"],"additionalProperties":false}`)
}
func (self *turnTool) Mode() string { return "parallel" }
func (self *turnTool) Tier() string { return "R" }

func (self *turnTool) Execute(ctx context.Context, callId string, args []byte, update func(*sidecar.HarnessToolUpdate)) (*sidecar.HarnessToolResult, error) {
	self.stateLock.Lock()
	self.calls += 1
	self.stateLock.Unlock()
	return &sidecar.HarnessToolResult{Text: strings.Repeat("ink ", turnNoteByteCount/4), Trust: "trusted"}, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "turn:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, cancel := context.WithTimeout(context.Background(), turnTimeout)
	defer cancel()
	catalog, err := sidecar.NewInferCatalog([]*sidecar.InferCatalogEntry{{
		Provider:         "engy",
		Model:            "glm-5.2",
		Kind:             sidecar.InferCatalogKindTee,
		Label:            sidecar.ComputeLabelA1,
		Efforts:          []sidecar.InferEffort{sidecar.InferEffortHigh},
		DefaultEffort:    sidecar.InferEffortHigh,
		ContextWindow:    128 * 1024,
		MaxOutput:        32 * 1024,
		Tools:            true,
		StructuredOutput: true,
		Modalities:       []sidecar.InferModality{sidecar.InferModalityText},
		License:          "Apache-2.0",
		Remote:           &sidecar.InferRemoteModel{ProviderModelId: "glm-5.2"},
	}}, sidecar.DefaultInferSettings())
	if err != nil {
		return err
	}
	router := &turnRouter{catalog: catalog}
	tool := &turnTool{}
	harness, err := sidecar.NewHarness(&sidecar.HarnessArgs{
		Router:  router,
		Journal: &turnJournal{},
		Skill:   &turnSkill{},
		Runs: &turnRuns{
			runs:   map[sidecar.Id]*sidecar.RunFile{},
			marks:  map[sidecar.Id][]string{},
			taints: map[sidecar.Id][]sidecar.RunTaintReason{},
			flags:  map[sidecar.Id]bool{},
		},
		Tools: map[string]*sidecar.HarnessToolSpec{turnToolName: {
			Name:     turnToolName,
			Profiles: []sidecar.HarnessProfile{sidecar.HarnessProfileLocal},
			BuiltIn:  true,
			New: func(harness *sidecar.Harness) (sidecar.HarnessTool, error) {
				return tool, nil
			},
		}},
		TurnHooks: map[string]sidecar.HarnessTurnHook{},
	})
	if err != nil {
		return err
	}
	defer harness.Close()
	agent, err := harness.NewAgent(ctx, &sidecar.HarnessAgentSpec{Model: turnModel, Tools: []string{turnToolName}})
	if err != nil {
		return err
	}
	report := &turnReport{}
	eventsLock := sync.Mutex{}
	unsubscribe := agent.Subscribe(func(event *sidecar.HarnessEvent) {
		eventsLock.Lock()
		defer eventsLock.Unlock()
		report.Events = append(report.Events, string(event.Type))
	})
	defer unsubscribe()
	if err := agent.Prompt(ctx, "Read the spike's note and say what it holds.", nil); err != nil {
		return err
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		return err
	}
	report.ToolCalls = tool.calls
	report.ModelCalls = router.calls
	if report.ToolCalls != 1 || report.ModelCalls != 2 {
		return fmt.Errorf("the turn made %d tool calls and %d model calls, not one and two", report.ToolCalls, report.ModelCalls)
	}
	stats := runtime.MemStats{}
	runtime.ReadMemStats(&stats)
	report.HeapInUseByteCount = stats.HeapInuse
	report.HeapSysByteCount = stats.HeapSys
	report.SysByteCount = stats.Sys
	eventsLock.Lock()
	encoded, err := json.Marshal(report)
	eventsLock.Unlock()
	if err != nil {
		return err
	}
	fmt.Println(string(encoded))
	return nil
}

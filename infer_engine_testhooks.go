//go:build linux && sidecar_testhooks && !android && !ios_extension && !sidecar_http

// The confined engine helper over a script, for a test binary that InferEngineProcess starts as ur-engine. The
// confinement, the protocol, the file checks and the loop are the shipped helper's. Only the engine library is not:
// the script answers each message in its place.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

// One message an agent's conversation sends its engine.
type InferEngineFixtureMessage struct {
	// The message's role, user or tool, and its text, which for a tool is its calls' results.
	Role string
	Text string
	// Whether the conversation may call tools.
	Tools bool
	// The file name of the model this helper loaded.
	Model string
	// Closed when the call is canceled.
	Canceled <-chan struct{}
}

// What the script answers a message with: a tool call where ToolName is set. Its text goes to emit as it comes.
type InferEngineFixtureAnswer struct {
	ToolName      string
	ToolArguments string
	Usage         InferUsage
}

// Answers one message, giving its text to emit as it comes.
type InferEngineFixtureScript func(message *InferEngineFixtureMessage, emit func(text string)) (*InferEngineFixtureAnswer, error)

// Confines this process as ur-engine confines itself, then serves the helper's protocol on stdio with script as the
// engine, and exits.
func ServeInferEngineFixtureForTest(script InferEngineFixtureScript) {
	settings := DefaultInferSettings()
	confinement, err := parseInferEngineConfineEnvironment(os.Environ())
	if err == nil {
		err = inferEngineConfine(confinement, settings, os.Args, os.Environ())
	}
	if err == nil {
		err = inferEngineHelperServe(context.Background(), os.Stdin, os.Stdout, &inferEngineFixture{script: script}, nil, settings)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// See inferEngineBackend.
type inferEngineFixture struct {
	script InferEngineFixtureScript
}

// One model for each instance asked for, all over the one script.
func (self *inferEngineFixture) load(params *inferEngineLoadParams) ([]inferEngineModel, error) {
	models := []inferEngineModel{}
	for range params.Settings.InstanceCount {
		models = append(models, &inferEngineFixtureModel{script: self.script, name: params.Model.Path})
	}
	return models, nil
}

// See inferEngineModel.
type inferEngineFixtureModel struct {
	script InferEngineFixtureScript
	name   string
}

// See inferEngineModel.
func (self *inferEngineFixtureModel) open(config *inferEngineConversationConfig) (inferEngineConversation, error) {
	return &inferEngineFixtureConversation{model: self, config: config, canceled: make(chan struct{})}, nil
}

// See inferEngineModel. A script reads nothing, so there is nothing to keep.
func (self *inferEngineFixtureModel) opening(config *inferEngineConversationConfig) (inferEngineOpening, error) {
	return nil, errInferEngineOpeningUnfit
}

// See inferEngineModel. A script holds nothing to free.
func (self *inferEngineFixtureModel) close() {}

// See inferEngineConversation.
type inferEngineFixtureConversation struct {
	model      *inferEngineFixtureModel
	config     *inferEngineConversationConfig
	canceled   chan struct{}
	cancelOnce sync.Once
}

// Asks the script and passes on its text and its tool call. A canceled call answers so, whatever the script said.
func (self *inferEngineFixtureConversation) send(message json.RawMessage, args *inferEngineSendArgs, chunk func(chunk *inferEngineChunk)) (*InferUsage, error) {
	decoded := &inferEngineMessage{}
	if err := json.Unmarshal(message, decoded); err != nil {
		return nil, err
	}
	var text strings.Builder
	for _, part := range decoded.Content {
		text.WriteString(part.Text)
		if part.Response != nil {
			text.WriteString(*part.Response)
		}
	}
	answer, err := self.model.script(&InferEngineFixtureMessage{
		Role: decoded.Role, Text: text.String(), Tools: self.config.Mode == inferEngineModeTools,
		Model: self.model.name, Canceled: self.canceled,
	}, func(text string) { chunk(&inferEngineChunk{Text: text}) })
	select {
	case <-self.canceled:
		return nil, errInferEngineCanceled
	default:
	}
	if err != nil {
		return nil, err
	}
	if answer == nil {
		return nil, errors.New("the script answered nothing")
	}
	if answer.ToolName != "" {
		chunk(&inferEngineChunk{ToolCalls: []*inferEngineToolCall{{Name: answer.ToolName, Arguments: json.RawMessage(answer.ToolArguments)}}})
	}
	usage := answer.Usage
	return &usage, nil
}

// See inferEngineConversation. Each message is the script's to answer, so none is made of several.
func (self *inferEngineFixtureConversation) joined(turns []*inferEngineMessage) (json.RawMessage, error) {
	return nil, errInferEngineTurnsUnfit
}

// See inferEngineConversation. Safe to call again.
func (self *inferEngineFixtureConversation) cancel() {
	self.cancelOnce.Do(func() { close(self.canceled) })
}

// See inferEngineConversation. A script holds nothing to free.
func (self *inferEngineFixtureConversation) close() {}

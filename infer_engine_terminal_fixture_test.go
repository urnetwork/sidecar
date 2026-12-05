//go:build linux && !ios_extension && !sidecar_http

// The MODEL-2 subprocess uses the desktop helper's confinement and protocol.
// The inference backend is the test echo engine with a scripted workspace tool
// and a single failure on a process that has already answered a call.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// Serves over stdio when the Server fixture starts this test as ur-engine.
func TestInferEngineTerminalFixture(t *testing.T) {
	if os.Getenv("UR_TEST_INFER_ENGINE_TERMINAL") != "1" {
		return
	}
	settings := DefaultInferSettings()
	confinement, err := parseInferEngineConfineEnvironment(os.Environ())
	if err == nil {
		err = inferEngineConfine(confinement, settings, os.Args, os.Environ())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	var answered atomic.Bool
	backend := &testInferEngineBackend{}
	backend.answer = func(conversation *testInferEngineConversation, message *inferEngineMessage, chunk func(*inferEngineChunk)) (*InferUsage, error) {
		var text strings.Builder
		for _, part := range message.Content {
			text.WriteString(part.Text)
		}
		// A failed warmed process cannot be reused. A fresh helper answers the
		// identical message successfully, so the caller's retry is observable.
		if strings.Contains(text.String(), "Recover the local terminal answer.") && answered.Load() {
			chunk(&inferEngineChunk{Text: "partial fixture answer"})
			os.Exit(3)
		}
		if message.Role == "tool" {
			if !strings.Contains(text.String(), "Private MODEL-2 workspace result.") {
				return nil, errors.New("the local helper received the wrong workspace result")
			}
			answered.Store(true)
			chunk(&inferEngineChunk{Text: "I read the terminal workspace note."})
			return &InferUsage{InputTokens: 12, OutputTokens: 6}, nil
		}
		if conversation.config.Mode == inferEngineModeTools && strings.Contains(text.String(), "Read the terminal workspace note.") {
			chunk(&inferEngineChunk{ToolCalls: []*inferEngineToolCall{{Name: "read", Arguments: json.RawMessage(`{"path":"terminal-note.txt"}`)}}})
			return &InferUsage{InputTokens: 10, OutputTokens: 4}, nil
		}
		answered.Store(true)
		chunk(&inferEngineChunk{Text: fmt.Sprintf("engine %d: ", os.Getpid())})
		return testInferEngineEcho(conversation, message, chunk)
	}
	if err := inferEngineHelperServe(context.Background(), os.Stdin, os.Stdout, backend, nil, settings); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

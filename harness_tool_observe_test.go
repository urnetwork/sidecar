//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"encoding/json"
	"testing"
)

// What a test that calls the tool name by itself got of it, for the checks of HarnessToolAnswersForTest. Nil does nothing.
func testHarnessAnswer(name string, result *HarnessToolResult) {
	if spec := harnessToolSpecs[name]; result != nil && spec != nil && spec.observe != nil {
		spec.observe(nil, nil, result)
	}
}

// The same for the tests outside this package.
func ObserveHarnessToolAnswerForTest(name string, result *HarnessToolResult) {
	testHarnessAnswer(name, result)
}

// The same of what a tool answers over MCP in members of its own, where the model of a Harness reads text.
func testHarnessAnswerData(t *testing.T, name string, data any) {
	t.Helper()
	text, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	testHarnessAnswer(name, &HarnessToolResult{Text: string(text)})
}

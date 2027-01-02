//go:build !js && !ios && !android && !sdk_mobile_bind

// SKL-20. Every answer that a test of this package gets from a tool is held to the one written form of each thing.

package mcp

import (
	"encoding/json"
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The members whose own meaning keeps another form, each with its reason.
var (
	testMcpToolReasons = map[string]string{
		"mail_read data.attachments.link": "a file in a message is a resource of MCP",
		"* resource":                      "a resource of MCP, which holds an answer that is too long, is read by its own address",
	}
	testMcpToolForms = sidecartest.NewToolForms(testMcpToolReasons)
)

// One call that a tool answered, with the session it was made in.
type testAnsweredCall struct {
	server    *McpServer
	hello     *sidecar.DaemonHello
	tool      string
	arguments map[string]any
	answer    []byte
}

// The answered calls, kept only where a test asks for them.
var testAnsweredCalls struct {
	stateLock sync.Mutex
	kept      bool
	calls     []*testAnsweredCall
}

// Holds one answer to the standard, and keeps the call where a test wants it.
func (self *testMcpConn) holdAnswer(params any, response *testMcpResponse) {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	call := struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}{}
	result := struct {
		StructuredContent json.RawMessage `json:"structuredContent"`
		Content           []struct {
			Text string `json:"text"`
		} `json:"content"`
	}{}
	if json.Unmarshal(encoded, &call) != nil || json.Unmarshal(response.Result, &result) != nil {
		return
	}
	answer := []byte(result.StructuredContent)
	if len(answer) == 0 && len(result.Content) != 0 {
		answer = []byte(result.Content[0].Text)
	}
	for _, issue := range testMcpToolForms.Issues(call.Name, answer) {
		self.t.Error(issue)
	}
	testAnsweredCalls.stateLock.Lock()
	defer testAnsweredCalls.stateLock.Unlock()
	if testAnsweredCalls.kept {
		testAnsweredCalls.calls = append(testAnsweredCalls.calls, &testAnsweredCall{server: self.server, hello: self.hello, tool: call.Name, arguments: call.Arguments, answer: answer})
	}
}

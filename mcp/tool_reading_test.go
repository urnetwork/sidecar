//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A call over MCP is read by the tool's input schema as the Harness reads its own. The answer says what was read another
// way, the call sink keeps what was sent, and the arguments' hash is of what was sent too.
func TestToolCallIsReadBySchema(t *testing.T) {
	env := newTestToolEnv(t)
	conn := env.conn("2025-06-18")
	for _, one := range []struct {
		tool      string
		arguments map[string]any
		text      string
		read      string
	}{
		{tool: "test_read", arguments: map[string]any{"text": "a", "size": 1}, text: "a"},
		{tool: "test_read", arguments: map[string]any{"text": "a", "size": "1"}, text: "a", read: `The call was read so: "size" as a number.`},
		{tool: "test_read", arguments: map[string]any{"text": []string{"a"}, "size": nil}, text: "a", read: `The call was read so: "text" as the one thing in its list.`},
		{tool: "test_read", arguments: map[string]any{"text": "20", "size": ""}, text: "20"},
		{tool: "test_read", arguments: map[string]any{"text": "a", "reason": "to see"}, text: "a", read: `The call was read so: without "reason", which the tool doesn't take.`},
		{tool: "test_write", arguments: map[string]any{"text": "a", "Size": "1"}, text: "a", read: `The call was read so: "size" by its name in other letters; "size" as a number.`},
	} {
		envelope := testEnvelopeOf(t, env.callTool(conn, "2025-06-18", one.tool, one.arguments))
		out := &testToolOut{}
		if err := json.Unmarshal(envelope.Data, out); err != nil || out.Text != one.text || envelope.CallRead != one.read {
			t.Errorf("%v: %+v, %q, %v", one.arguments, out, envelope.CallRead, err)
		}
	}
	sunk := env.sink.sunk()
	if len(sunk) != 1 || !bytes.Contains(sunk[0].arguments, []byte(`"Size":"1"`)) || !bytes.Contains(sunk[0].result, []byte(`"call_read"`)) {
		t.Errorf("the sink has %s", sunk)
	}
}

// A refusal names the member and what it takes, by the schema, and nothing of the call. A tool that writes goes on without
// no word that it doesn't know.
func TestToolRefusalNamesTheMember(t *testing.T) {
	env := newTestToolEnv(t)
	conn := env.conn("2025-06-18")
	const secret = "private-word"
	for _, one := range []struct {
		tool      string
		arguments map[string]any
		want      string
	}{
		{tool: "test_read", arguments: map[string]any{"text": "a", "size": secret}, want: `the arguments do not fit the tool's input schema: Arguments member "size" must have type integer.`},
		{tool: "test_read", arguments: map[string]any{}, want: `the arguments do not fit the tool's input schema: Arguments needs the required member "text".`},
		{tool: "test_read", arguments: map[string]any{"text": "a", secret: 1}, want: `the arguments do not fit the tool's input schema: Arguments accepts only "network", "size", "text".`},
		{tool: "test_read", arguments: map[string]any{"text": "a", "sizes": 1}, want: `Did you mean "size"?`},
		{tool: "test_read", arguments: map[string]any{"text": []string{"a", secret}}, want: `Arguments member "text" must have type string.`},
		{tool: "test_write", arguments: map[string]any{"text": "a", "reason": secret}, want: `Arguments accepts only "network", "size", "text".`},
		// the network was found by the call's own words, so another spelling of the member would act on another one
		{tool: "test_read", arguments: map[string]any{"text": "a", "net_work": secret}, want: `Arguments member "network" is a network's id or name`},
		{tool: "test_read", arguments: map[string]any{"text": "a", "network": []string{secret}}, want: `Arguments member "network" is a network's id or name`},
	} {
		response := env.callTool(conn, "2025-06-18", one.tool, one.arguments)
		wantMcpError(t, response, McpCodeInvalidArguments, one.want)
		if strings.Contains(response.Error.Message+string(response.Error.Data), secret) {
			t.Errorf("%v: the refusal repeats the call: %s", one.arguments, response.Error.Message)
		}
	}
	if len(env.sink.sunk()) != 1 {
		t.Errorf("the sink has %d calls", len(env.sink.sunk()))
	}
}

// Every tool of the daemon's catalog has a reader, but the one whose schema has forms that no reader knows; and what a tool
// takes without saying so is in no schema that a session is sent.
func TestCatalogToolsAreRead(t *testing.T) {
	env := newTestEvsRepoEnv(t)
	catalog := NewDaemonMcpCatalog(env.server, nil)
	for name, tool := range catalog.tools {
		schema, err := json.Marshal(tool.tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		if reader := sidecar.NewToolArguments(name, schema, false); (reader == nil) != (name == "enclave_exec") {
			t.Errorf("%s: read %t", name, reader != nil)
		}
		for _, member := range sidecar.ToolArgumentsUndeclared(name) {
			if bytes.Contains(schema, []byte(`"`+member+`"`)) {
				t.Errorf("%s declares %s", name, member)
			}
		}
	}
}

// A network whose person knows its repositories by name.
type testNamedMcpNetwork struct {
	*fakeMcpEvsNetwork
	names map[sidecar.Id]string
}

// The names the test gave.
func (self *testNamedMcpNetwork) PersonRepoNames(context.Context) (map[sidecar.Id]string, error) {
	return self.names, nil
}

// An id alone, as the calls of this file give none.
func (self *testNamedMcpNetwork) RepoIdNamed(_ context.Context, text string) (sidecar.Id, error) {
	return sidecar.ParseId(text)
}

// A part of a repository's name picks it, and where none has it the answer says so and shows them all.
func TestEvsReposPicksByName(t *testing.T) {
	env := newTestEvsRepoEnv(t)
	env.daemon.hostNetwork(env.networkId, &testNamedMcpNetwork{fakeMcpEvsNetwork: env.evs, names: map[sidecar.Id]string{env.general: "lantern"}})
	catalog := NewDaemonMcpCatalog(env.server, nil)
	catalog.Install(env.server)
	const version = "2025-11-25"
	conn := env.conn(version)
	list := func(arguments map[string]any) *mcpEvsReposOut {
		out := &mcpEvsReposOut{}
		testViewData(t, env.callTool(conn, version, "evs_repos", arguments), out)
		return out
	}
	all := list(map[string]any{})
	if len(all.Repos) < 2 || all.Note != "" {
		t.Fatalf("%+v", all)
	}
	picked := list(map[string]any{"query": "plum-studio/lantern"})
	if len(picked.Repos) != 1 || picked.Repos[0].RepoId != env.general.String() || !strings.HasPrefix(picked.Note, "query picked 1 of ") {
		t.Errorf("%+v", picked)
	}
	if none := list(map[string]any{"query": "garden"}); len(none.Repos) != len(all.Repos) || !strings.Contains(none.Note, "all of them") {
		t.Errorf("%+v", none)
	}
}

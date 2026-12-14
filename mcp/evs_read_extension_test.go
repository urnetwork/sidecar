//go:build !js && !ios && !android && !sdk_mobile_bind

// Two in-memory SDK negotiation paths using the actual server configuration.
// This synthetic test identifier has no registration in the daemon.
package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"reflect"
	"sync/atomic"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/urnetwork/sidecar"
)

const testEvsReadExtension = "meter.example/evs-read"

func testEvsReadSettings() map[string]any {
	return map[string]any{"unit": "accepted-relay-http-request-response-with-framing-retries-and-key-lookups", "requiredNullable": true}
}

func newTestEvsAgreement(t *testing.T) *testEvsToolEnv {
	t.Helper()
	env := newTestEvsToolEnv(t)
	if err := env.server.EnableEvsReadExtension(testEvsReadExtension); err != nil {
		t.Fatal(err)
	}
	return env
}

func testEvsClient(t *testing.T, env *testEvsToolEnv, version string, settings map[string]any, agreed bool) *gomcp.ClientSession {
	t.Helper()
	return testEvsClientNamed(t, env, version, testEvsReadExtension, settings, agreed)
}

func testEvsClientNamed(t *testing.T, env *testEvsToolEnv, version, name string, settings map[string]any, agreed bool) *gomcp.ClientSession {
	t.Helper()
	client := testEvsNamedClient(name, settings)
	session, _ := testEvsConnectNamed(t, env, client, version, name, agreed)
	return session
}

func testEvsNamedClient(name string, settings map[string]any) *gomcp.Client {
	caps := &gomcp.ClientCapabilities{}
	if settings != nil {
		caps.AddExtension(name, settings)
	}
	return gomcp.NewClient(&gomcp.Implementation{Name: "same-client", Version: "1"}, &gomcp.ClientOptions{Capabilities: caps})
}

// Observe EOF at the SDK reader before its clean shutdown hides the read error.
type testEvsClientPipe struct {
	io.ReadCloser
	eof       atomic.Bool
	serverEnd net.Conn
	served    <-chan struct{}
}

func (self *testEvsClientPipe) Read(p []byte) (int, error) {
	n, err := self.ReadCloser.Read(p)
	if err == io.EOF {
		self.eof.Store(true)
	}
	return n, err
}

func testEvsConnectNamed(t *testing.T, env *testEvsToolEnv, client *gomcp.Client, version, name string, agreed bool) (*gomcp.ClientSession, *testEvsClientPipe) {
	t.Helper()
	left, right := net.Pipe()
	ctx, cancel := context.WithCancel(t.Context())
	hello := env.claude.RelayHello("builder")
	done := make(chan struct{})
	pipe := &testEvsClientPipe{ReadCloser: right, serverEnd: left, served: done}
	server := env.server
	go func() {
		defer close(done)
		defer left.Close()
		server.Serve(ctx, hello, left)
	}()
	t.Cleanup(func() {
		cancel()
		right.Close()
		<-done
	})
	session, err := client.Connect(ctx, &gomcp.IOTransport{Reader: pipe, Writer: right}, &gomcp.ClientSessionOptions{ProtocolVersion: version})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		right.Close()
		session.Close()
	})
	welcome := session.InitializeResult()
	if welcome.ProtocolVersion != version || welcome.Capabilities == nil {
		t.Fatalf("unexpected handshake %+v", welcome)
	}
	accepted, present := welcome.Capabilities.Extensions[name]
	if present != agreed || present && !reflect.DeepEqual(accepted, testEvsReadSettings()) {
		t.Fatalf("%s capability %q = %v, expected agreement %t", version, name, accepted, agreed)
	}
	return session, pipe
}

func testEvsClientRead(t *testing.T, env *testEvsToolEnv, client *gomcp.ClientSession, agreed bool) {
	t.Helper()
	want := "3"
	if agreed {
		want = "null"
	}
	testEvsClientReadCounts(t, env, client, agreed, want, want)
}

func testEvsClientReadCounts(t *testing.T, env *testEvsToolEnv, client *gomcp.ClientSession, agreed bool, want, wantResource string) {
	t.Helper()
	testEvsClientReadPathCounts(t, env, client, "notes", agreed, want, wantResource)
}

func testEvsClientReadPathCounts(t *testing.T, env *testEvsToolEnv, client *gomcp.ClientSession, path string, agreed bool, want, wantResource string) {
	t.Helper()
	list, err := client.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if agreed && (list.TTLMs != 0 || list.CacheScope != "private") {
		t.Fatalf("cache hint %+v", list.Cacheable)
	}
	found := false
	for _, tool := range list.Tools {
		if tool.Name != "evs_read" {
			continue
		}
		found = true
		raw, err := json.Marshal(tool.OutputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema jsonschema.Schema
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		resolved, err := schema.Resolve(nil)
		if err != nil {
			t.Fatal(err)
		}
		instance := map[string]any{"trust": "own", "source": "evs"}
		if resolved.Validate(instance) == nil {
			t.Fatal("count became optional")
		}
		for _, value := range []any{nil, float64(0), float64(19), float64(-1), 0.5, "0"} {
			instance["metered_bytes"] = value
			valid := value == float64(0) || value == float64(19) || value == nil && agreed
			if err := resolved.Validate(instance); (err == nil) != valid {
				t.Fatalf("agreement %t, schema validation for count %#v: %v", agreed, value, err)
			}
		}
	}
	if !found {
		t.Fatal("missing evs_read")
	}
	answer, err := client.CallTool(t.Context(), &gomcp.CallToolParams{Name: "evs_read", Arguments: map[string]any{
		"repo": env.general.String(), "path": path,
	}})
	if err != nil {
		t.Fatal(err)
	}
	structured, err := json.Marshal(answer.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	testEvsReadCount(t, structured, want)
	if len(answer.Content) != 1 {
		t.Fatal("missing text")
	}
	text, ok := answer.Content[0].(*gomcp.TextContent)
	if !ok {
		t.Fatal("evs_read did not return text")
	}
	testEvsReadCount(t, json.RawMessage(text.Text), want)
	resource, err := client.ReadResource(t.Context(), &gomcp.ReadResourceParams{URI: McpEvsUri(env.general, path)})
	if err != nil || len(resource.Contents) != 1 {
		t.Fatalf("resource %v, %v", resource, err)
	}
	testEvsReadCount(t, json.RawMessage(resource.Contents[0].Text), wantResource)
	if agreed && (resource.TTLMs != 0 || resource.CacheScope != "private") {
		t.Fatalf("resource cache hint %+v", resource.Cacheable)
	}
}

// Same client name, instructions and protocol date, separate sessions on the same SDK server.
func TestMcpEvsMeterExtensionSdk(t *testing.T) {
	env := newTestEvsToolEnv(t)
	profile := testEvsReadProfile(map[string]mcpEvsReadReport{
		"large-count": {complete: true, relayed: 1<<53 + 1},
	})
	if err := env.server.enableEvsReadExtension(testEvsReadExtension, profile); err != nil {
		t.Fatal(err)
	}
	env.putWith(env.general, "notes", "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
	env.putWith(env.general, "large-count", "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
	env.setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeNetwork), HolderReachable: true})
	for _, version := range testMcpVersions {
		legacy := testEvsClient(t, env, version, nil, false)
		compatible := testEvsClient(t, env, version, testEvsReadSettings(), true)
		testEvsClientRead(t, env, legacy, false)
		testEvsClientRead(t, env, compatible, true)
		precise, err := compatible.CallTool(t.Context(), &gomcp.CallToolParams{Name: "evs_read", Arguments: map[string]any{
			"repo": env.general.String(), "path": "large-count",
		}})
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(precise.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		testEvsReadCount(t, encoded, "9007199254740993")
		testEvsClientRead(t, env, legacy, false)
	}
}

// A client offering both features to the ordinary daemon registration sees no agreement.
func TestMcpEvsMeterExtensionUninstalled(t *testing.T) {
	env := newTestEvsToolEnv(t)
	env.putWith(env.general, "notes", "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		client := testEvsClient(t, env, version, testEvsReadSettings(), false)
		testEvsClientRead(t, env, client, false)
	}
}

func TestMcpEvsMeterExtensionPartial(t *testing.T) {
	env := newTestEvsAgreement(t)
	env.putWith(env.general, "notes", "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		for _, offer := range []map[string]any{
			{"unit": testEvsReadSettings()["unit"]},
			{"requiredNullable": true},
			{"requiredNullable": true, "unit": "content-length"},
			{"requiredNullable": false, "unit": testEvsReadSettings()["unit"]},
			{"requiredNullable": "true", "unit": testEvsReadSettings()["unit"]},
			{"requiredNullable": true, "unit": []any{testEvsReadSettings()["unit"]}},
			{"requiredNullable": true, "unit": testEvsReadSettings()["unit"], "extra": true},
			{},
		} {
			client := testEvsClient(t, env, version, offer, false)
			testEvsClientRead(t, env, client, false)
		}
	}
}

func TestMcpEvsMeterExtensionDrift(t *testing.T) {
	env := newTestEvsAgreement(t)
	env.putWith(env.general, "notes", "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
	conn := env.conn("2026-07-28")
	offer := testMcpLatestMeta()
	offer[gomcp.MetaKeyClientCapabilities] = map[string]any{"extensions": map[string]any{testEvsReadExtension: testEvsReadSettings()}}
	if r := conn.call("server/discover", map[string]any{"_meta": offer}); r.Error != nil {
		t.Fatal(r.Error)
	}
	for _, meta := range []map[string]any{testMcpLatestMeta(), nil} {
		for method, params := range map[string]map[string]any{
			"tools/list":     {"_meta": meta},
			"tools/call":     {"_meta": meta, "name": "evs_read", "arguments": map[string]any{"repo": env.general.String(), "path": "notes"}},
			"resources/read": {"_meta": meta, "uri": McpEvsUri(env.general, "notes")},
		} {
			wantMcpError(t, conn.call(method, params), jsonrpc.CodeInvalidParams, "inconsistent read agreement")
		}
	}
	wantMcpError(t, conn.call("server/discover", map[string]any{"_meta": testMcpLatestMeta()}), jsonrpc.CodeInvalidParams, "inconsistent read agreement")
	// Per-request metadata cannot turn on the new unit without an exchange.
	direct := env.conn("2026-07-28")
	wantMcpError(t, direct.call("tools/list", map[string]any{"_meta": offer}), jsonrpc.CodeInvalidParams, "inconsistent read agreement")
	wantMcpError(t, direct.call("server/discover", map[string]any{"_meta": offer}), jsonrpc.CodeInvalidParams, "inconsistent read agreement")
	repo := env.evs.repos[env.general]
	repo.stateLock.Lock()
	defer repo.stateLock.Unlock()
	if len(repo.readArgs) != 0 {
		t.Fatal("a mismatched request reached the repo")
	}
}

// The CLI must recognize the same offers that the server can accept, even
// though the CLI never negotiates a schema on the reader's behalf.
func TestMcpEvsMeterRelayOffer(t *testing.T) {
	check, err := NewMcpEvsReadOfferCheck(testEvsReadExtension)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "vendor/", "missing", "a/b/c"} {
		if invalid, err := NewMcpEvsReadOfferCheck(name); err == nil || invalid != nil {
			t.Fatalf("accepted invalid identifier %q", name)
		}
	}
	for _, c := range []struct {
		name  string
		value any
		want  bool
	}{
		{testEvsReadExtension, testEvsReadSettings(), true},
		{"unrelated.example/evs-read", testEvsReadSettings(), false},
		{testEvsReadExtension, nil, false},
		{testEvsReadExtension, "invalid", false},
		{testEvsReadExtension, map[string]any{"unit": testEvsReadSettings()["unit"]}, false},
		{testEvsReadExtension, map[string]any{"requiredNullable": true, "unit": "content-length"}, false},
		{testEvsReadExtension, map[string]any{"requiredNullable": "true", "unit": testEvsReadSettings()["unit"]}, false},
		{testEvsReadExtension, map[string]any{"requiredNullable": true, "unit": testEvsReadSettings()["unit"], "extra": true}, false},
	} {
		caps := map[string]any{"extensions": map[string]any{c.name: c.value}}
		meta := testMcpLatestMeta()
		meta[gomcp.MetaKeyClientCapabilities] = caps
		for method, params := range map[string]any{
			"initialize":      map[string]any{"capabilities": caps},
			"server/discover": map[string]any{"_meta": meta},
		} {
			raw, err := json.Marshal(params)
			if err != nil {
				t.Fatal(err)
			}
			if check(method, raw) != c.want || check("tools/list", raw) || check("tools/call", raw) ||
				check("resources/read", raw) || check(method, nil) || check(method, json.RawMessage("{")) {
				t.Fatalf("offer classification for %s, %s", method, raw)
			}
		}
	}
}

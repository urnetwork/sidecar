//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/urnetwork/sidecar"
)

// Every tool of the one catalog has its line, so that a new one is decided before anybody outside gets it, and no line is
// of a tool that went.
func TestMcpOutsideRightsHoldTheCatalog(t *testing.T) {
	names := map[string]bool{}
	for _, entry := range testMcpCatalogDocument(t).Tools {
		names[entry.Name] = true
		right := mcpOutsideRights[entry.Name]
		if right == nil {
			t.Errorf("nobody decided whether an assistant outside URnetwork gets %s (outside_rights.go)", entry.Name)
			continue
		}
		if (right.never != nil) == (0 < len(right.areas)) && entry.Name != "skill_read" {
			t.Errorf("%s has neither areas nor a refusal, or both", entry.Name)
		}
	}
	for name := range mcpOutsideRights {
		if !names[name] {
			t.Errorf("%s is no tool of the catalog", name)
		}
	}
	// a person's own acts, money, open ports and other sign-ins, whatever was allowed
	everything := &sidecar.AssistantUse{Areas: sidecar.AssistantAreas, Change: true}
	for _, name := range []string{"approval_answer", "disclosure_ack", "buy", "harness_run", "web_search", "service_call",
		"tls_publish", "socket_listen", "bridge_expose", "bridge_forward", "enclave_exec", "enclave_create", "ur", "proxy_create"} {
		if mcpOutsideRefusal(name, McpTierRead, everything) == nil {
			t.Errorf("an assistant outside URnetwork gets %s", name)
		}
	}
}

func TestMcpOutsideRights(t *testing.T) {
	use := func(change bool, areas ...sidecar.AssistantArea) *sidecar.AssistantUse {
		return &sidecar.AssistantUse{Areas: areas, Change: change}
	}
	for _, test := range []struct {
		name    string
		tool    string
		tier    McpTier
		use     *sidecar.AssistantUse
		refusal *McpError
	}{
		{"a read in its area", "evs_read", McpTierRead, use(false, sidecar.AssistantAreaFiles), nil},
		{"a read in another", "mail_read", McpTierRead, use(true, sidecar.AssistantAreaFiles), errMcpOutsideArea},
		{"a write by one that reads", "evs_write", McpTierWrite, use(false, sidecar.AssistantAreaFiles), errMcpOutsideChange},
		{"a write by one that changes", "evs_write", McpTierWrite, use(true, sidecar.AssistantAreaFiles), nil},
		{"an outward act by one that reads", "dns_set", McpTierOutward, use(false, sidecar.AssistantAreaNetwork), errMcpOutsideChange},
		{"the search with a part missing", "search", McpTierRead, use(false, sidecar.AssistantAreaFiles, sidecar.AssistantAreaMail), errMcpOutsideArea},
		{"the search", "search", McpTierRead, use(false, sidecar.AssistantAreaFiles, sidecar.AssistantAreaMail, sidecar.AssistantAreaSessions), nil},
		{"a tool nobody decided about", "new_tool", McpTierRead, use(true, sidecar.AssistantAreas...), errMcpOutsideUnknown},
		{"a tool that isn't installed counts as a change", "usage", 0, use(false, sidecar.AssistantAreaNetwork), errMcpOutsideChange},
		{"no approval", "evs_read", McpTierRead, nil, errMcpOutsideUnknown},
	} {
		if refusal := mcpOutsideRefusal(test.tool, test.tier, test.use); refusal != test.refusal {
			t.Errorf("%s: %v, not %v", test.name, refusal, test.refusal)
		}
	}
	for uri, refusal := range map[string]*McpError{
		"ur://evs/0/a": nil, "ur://mail/{alias}": errMcpOutsideArea, "ur://record/vault": errMcpOutsideArea, "ur://other": errMcpOutsideUnknown, "": errMcpOutsideUnknown,
	} {
		if answer := mcpOutsideResourceRefusal(uri, use(true, sidecar.AssistantAreaFiles)); answer != refusal {
			t.Errorf("%s: %v, not %v", uri, answer, refusal)
		}
	}
}

// What a test tool saw of the call that reached it.
type testOutsideSeen struct {
	RunId   string `json:"run_id"`
	Network string `json:"on_network"`
	Agent   string `json:"agent"`
	Tainted bool   `json:"tainted"`
}

type testOutsideEnv struct {
	*testToolEnv
	assistants *McpAssistants
	access     *sidecar.AssistantAccess
	over       atomic.Bool
	server     *httptest.Server
}

func newTestOutsideEnv(t *testing.T, change bool, areas ...sidecar.AssistantArea) *testOutsideEnv {
	t.Helper()
	seen := func(ctx context.Context, call *McpCall, in *testToolIn, result *McpResult) (*testOutsideSeen, error) {
		result.Member()
		return &testOutsideSeen{RunId: call.RunId.String(), Network: call.NetworkId.String(), Agent: call.Session.Agent().Label, Tainted: call.Tainted()}, nil
	}
	access := func(call *McpCall, in *testToolIn) ([]McpAccess, error) { return nil, nil }
	env := &testOutsideEnv{testToolEnv: newTestToolEnvWith(t, func(catalog *McpCatalog) {
		AddTool(catalog, &McpToolSpec[testToolIn]{Name: "evs_list", Tier: McpTierRead, Description: "reads", Access: access}, seen)
		AddTool(catalog, &McpToolSpec[testToolIn]{Name: "evs_write", Tier: McpTierWrite, Description: "writes", Access: access}, seen)
		AddTool(catalog, &McpToolSpec[testToolIn]{Name: "mail_list", Tier: McpTierRead, Description: "reads mail", Access: access}, seen)
		AddTool(catalog, &McpToolSpec[testToolIn]{Name: "tls_publish", Tier: McpTierOutward, Description: "opens a port", Access: access}, seen)
	})}
	env.assistants = NewMcpAssistants(env.testToolEnv.server)
	env.access = &sidecar.AssistantAccess{NetworkId: env.networkId, ApprovalId: sidecar.NewId(),
		Use: &sidecar.AssistantUse{Name: "ChatGPT", Areas: areas, Change: change},
		Holds: func(ctx context.Context) error {
			if env.over.Load() {
				return errors.New("over")
			}
			return nil
		}}
	env.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { env.assistants.ServeAssistant(w, r, env.access) }))
	t.Cleanup(env.server.Close)
	return env
}

func (self *testOutsideEnv) connect(t *testing.T) *gomcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), mcpTestTimeout)
	t.Cleanup(cancel)
	client := gomcp.NewClient(&gomcp.Implementation{Name: "outside", Version: "1"}, nil)
	session, err := client.Connect(ctx, &gomcp.StreamableClientTransport{Endpoint: self.server.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}

func testOutsideCall(t *testing.T, session *gomcp.ClientSession, tool string, arguments map[string]any) (*testOutsideSeen, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), mcpTestTimeout)
	defer cancel()
	arguments["text"] = "hello"
	answer, err := session.CallTool(ctx, &gomcp.CallToolParams{Name: tool, Arguments: arguments})
	if err != nil {
		return nil, err
	}
	encoded, _ := json.Marshal(answer.StructuredContent)
	envelope := struct {
		Data *testOutsideSeen `json:"data"`
	}{}
	if answer.IsError || json.Unmarshal(encoded, &envelope) != nil || envelope.Data == nil {
		t.Fatalf("%s answers %s", tool, encoded)
	}
	return envelope.Data, nil
}

func testOutsideRefused(t *testing.T, err error, refusal *McpError) {
	t.Helper()
	var wire *jsonrpc.Error
	if !errors.As(err, &wire) || wire.Code != refusal.Code || !strings.Contains(wire.Message, refusal.Message) {
		t.Fatalf("%v, not %v", err, refusal)
	}
}

// An assistant over HTTP: the tools it was allowed alone, in its one network, in a run of its own that is tainted from the
// start and stays the same over connections, until it is over.
func TestMcpOutsideAssistantOverHttp(t *testing.T) {
	env := newTestOutsideEnv(t, false, sidecar.AssistantAreaFiles)
	// a second network of the same computer is never reached, and doesn't make the call ambiguous
	otherId, _ := env.daemon.host(t, sidecar.SidecarStateOnline, env.clock)
	session := env.connect(t)
	ctx, cancel := context.WithTimeout(context.Background(), mcpTestTimeout)
	defer cancel()

	listed, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for _, tool := range listed.Tools {
		names = append(names, tool.Name)
	}
	if !slices.Equal(names, []string{"evs_list"}) {
		t.Fatalf("the assistant is listed %v", names)
	}

	first, err := testOutsideCall(t, session, "evs_list", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if first.RunId != env.access.ApprovalId.String() || first.Network != env.networkId.String() || !first.Tainted ||
		!strings.HasPrefix(first.Agent, "assistant-chatgpt-") {
		t.Fatalf("the call ran as %+v", first)
	}
	again, err := testOutsideCall(t, env.connect(t), "evs_list", map[string]any{"network": env.networkId.String()})
	if err != nil || *again != *first {
		t.Fatalf("another connection ran as %+v, %v", again, err)
	}

	_, err = testOutsideCall(t, session, "evs_list", map[string]any{"network": otherId.String()})
	testOutsideRefused(t, err, errMcpOutsideNetwork)
	_, err = testOutsideCall(t, session, "evs_write", map[string]any{})
	testOutsideRefused(t, err, errMcpOutsideChange)
	_, err = testOutsideCall(t, session, "mail_list", map[string]any{})
	testOutsideRefused(t, err, errMcpOutsideArea)
	_, err = testOutsideCall(t, session, "tls_publish", map[string]any{})
	testOutsideRefused(t, err, errMcpOutsidePort)
	_, err = testOutsideCall(t, session, "test_read", map[string]any{})
	testOutsideRefused(t, err, errMcpOutsideUnknown)
	// it is told of no change, so it can't watch the network
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, env.server.URL,
		strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"resources/subscribe","params":{"uri":"`+McpAclGrantsUri+`"}}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Mcp-Protocol-Version": "2025-06-18"} {
		request.Header.Set(name, value)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if body, err := io.ReadAll(response.Body); err != nil || !strings.Contains(string(body), `"code":-32601`) {
		t.Fatalf("a subscription is answered %s, %v", body, err)
	}

	env.over.Store(true)
	_, err = testOutsideCall(t, session, "evs_list", map[string]any{})
	testOutsideRefused(t, err, errMcpOutsideEnded)
}

// An assistant that ends stops the call it has under way.
func TestMcpOutsideAssistantEnds(t *testing.T) {
	env := newTestOutsideEnv(t, true, sidecar.AssistantAreas...)
	session := env.assistants.session(env.access)
	env.assistants.EndAssistant(env.access.ApprovalId)
	if session.outside.ctx.Err() == nil || session.outside.holds(context.Background()) != errMcpOutsideEnded {
		t.Fatal("an assistant that ended goes on")
	}
	// and one that never came ends without harm
	env.assistants.EndAssistant(sidecar.NewId())
}

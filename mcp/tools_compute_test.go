//go:build !js && !ios && !android && !sdk_mobile_bind

// BAL-M12-20's compute tools over MCP: they join the daemon's catalog only once §16.5's design table names them
// (CSURF-M11-02's rows, CONTRACTS C-29), both R and the catalog check passing with them; compute_spend refuses a
// session on any device but the person's consented one with its constant text, before the compute client is asked;
// a network with no compute answers unavailable; and neither tool takes an argument it does not name.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A network whose compute host answers as the test sets: whether it is the consented device, and no compute client,
// counting each time one is asked.
type fakeMcpComputeNetwork struct {
	*fakeMcpNetwork
	consented   bool
	clientAsked int
}

func (self *fakeMcpComputeNetwork) ComputeClient() (*sidecar.ComputeClient, error) {
	self.clientAsked += 1
	return nil, sidecar.ErrComputeClientClosed
}

func (self *fakeMcpComputeNetwork) ComputeConsentedDevice() (bool, error) {
	return self.consented, nil
}

func (self *fakeMcpComputeNetwork) ComputeBudgetLeft(ctx context.Context, agentId sidecar.Id) (*sidecar.ComputeBudgetLeft, error) {
	return nil, nil
}

var _ sidecar.ComputeToolHost = (*fakeMcpComputeNetwork)(nil)

// The two join the daemon's catalog only once the design table names them: not now, and with the rows, both at R,
// the catalog check passing.
func TestComputeToolsJoinTheCatalogOnceDesigned(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	server := newTestMcpServer(newFakeMcpDaemon(), clock)
	names := NewDaemonMcpCatalog(server, nil).Names()
	if mcpComputeToolsDesigned() != (slices.Contains(names, mcpToolComputeBalance) && slices.Contains(names, mcpToolComputeSpend)) {
		t.Fatalf("designed %t, the catalog %v", mcpComputeToolsDesigned(), names)
	}
	if slices.Contains(names, mcpToolComputeBalance) != slices.Contains(names, mcpToolComputeSpend) {
		t.Fatalf("one of the two registered: %v", names)
	}
	saved := mcpCatalogDesign
	t.Cleanup(func() { mcpCatalogDesign = saved })
	if !mcpComputeToolsDesigned() {
		mcpCatalogDesign = append(slices.Clone(saved),
			mcpCatalogDesignTool{name: mcpToolComputeBalance, tier: McpTierRead, owner: "BAL-M12-20"},
			mcpCatalogDesignTool{name: mcpToolComputeSpend, tier: McpTierRead, owner: "BAL-M12-20"})
	}
	catalog := NewDaemonMcpCatalog(server, nil)
	if err := checkMcpCatalog(catalog); err != nil {
		t.Error(err)
	}
	if names := catalog.Names(); !slices.Contains(names, mcpToolComputeBalance) || !slices.Contains(names, mcpToolComputeSpend) {
		t.Errorf("with the rows, the catalog %v", names)
	}
	spend := catalog.tools[mcpToolComputeSpend]
	if spend == nil || spend.tier != McpTierRead || spend.mayAct || !strings.Contains(spend.tool.Description, "recent UTC days") ||
		!strings.Contains(spend.tool.Description, "person's own device") {
		t.Fatal("the Spend listing must describe the returned window and its consented read scope")
	}
}

// compute_spend refuses a session on a device that is not the person's consented one, its text constant, before any
// compute client is asked; on the consented device a network whose compute is not running answers unavailable, as
// compute_balance does, and a network with no compute host is unavailable too. A breakdown no route takes is refused.
func TestComputeSpendOnlyOnTheConsentedDevice(t *testing.T) {
	ctx := context.Background()
	network := &fakeMcpComputeNetwork{fakeMcpNetwork: &fakeMcpNetwork{}}
	call := &McpCall{NetworkId: sidecar.NewId(), Network: network}
	if _, err := mcpComputeSpend(ctx, call, &mcpComputeSpendIn{By: "model"}); !errors.Is(err, errMcpComputeNotConsentedDevice) || network.clientAsked != 0 {
		t.Fatalf("not the consented device: %v, the client asked %d times", err, network.clientAsked)
	}
	network.consented = true
	if _, err := mcpComputeSpend(ctx, call, &mcpComputeSpendIn{By: "model"}); !errors.Is(err, errMcpComputeUnavailable) || network.clientAsked != 1 {
		t.Errorf("no compute client: %v, asked %d", err, network.clientAsked)
	}
	if _, err := mcpComputeBalance(ctx, call); !errors.Is(err, errMcpComputeUnavailable) {
		t.Errorf("the balance with no compute client: %v", err)
	}
	if _, err := mcpComputeSpend(ctx, call, &mcpComputeSpendIn{By: "sidecar"}); !errors.Is(err, errMcpComputeArguments) {
		t.Errorf("a breakdown by sidecar: %v", err)
	}
	plain := &McpCall{NetworkId: sidecar.NewId(), Network: &fakeMcpNetwork{}}
	if _, err := mcpComputeBalance(ctx, plain); !errors.Is(err, errMcpComputeUnavailable) {
		t.Errorf("a network with no compute: %v", err)
	}
	if _, err := mcpComputeSpend(ctx, nil, &mcpComputeSpendIn{}); !errors.Is(err, errMcpComputeUnavailable) {
		t.Errorf("no call: %v", err)
	}
}

type testMcpSpendPlatform struct {
	sidecar.SidecarApiPlatform
	roundTrip func(*http.Request) (*http.Response, error)
}

func (self *testMcpSpendPlatform) ApiTransport() http.RoundTripper {
	return self
}

func (self *testMcpSpendPlatform) RoundTrip(request *http.Request) (*http.Response, error) {
	return self.roundTrip(request)
}

type testMcpSpendNetwork struct {
	*mcpSidecarNetwork
	floorIdentity *sidecar.SidecarIdentity
	floorReads    atomic.Int32
	matched       func()
	once          sync.Once
}

// Only this enrolled device has a verified unrestricted model policy in the fixture.
func (self *testMcpSpendNetwork) McpModelFloor(_ context.Context, networkId sidecar.Id) (sidecar.ComputeModelRule, error) {
	want, current := self.floorIdentity, self.Identity()
	if want == nil || current == nil || networkId == (sidecar.Id{}) || networkId != want.NetworkId ||
		current.NetworkId != networkId || current.SidecarId != want.SidecarId ||
		current.ClientId != want.ClientId || current.Generation != want.Generation {
		return "", errMcpFloorUnknown
	}
	self.floorReads.Add(1)
	return "", nil
}

// A successful result reaches the matcher between the initial policy check and its release recheck.
// The error scrubber also asks for a matcher, after the recheck or a failed initial read.
func (self *testMcpSpendNetwork) SecretMatcher() (*sidecar.SecretMatcher, error) {
	matcher, err := self.mcpSidecarNetwork.SecretMatcher()
	if err == nil && self.floorReads.Load() == 1 && self.matched != nil {
		self.once.Do(self.matched)
	}
	return matcher, err
}

func TestComputeSpendCatalogChecksTheShapedResult(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), sidecartest.Scaled(30*time.Second))
	defer cancel()
	net := sidecartest.NewNet(ctx, nil)
	t.Cleanup(net.Close)
	tier, err := net.AdmissionTier()
	if err != nil {
		t.Fatal(err)
	}
	admission := sidecartest.NewAdmissionNet(t, tier)
	t.Cleanup(admission.Close)
	settings := sidecar.DefaultSidecarSettings()
	device, err := net.AddSidecarIn("mcp spend", admission.NetworkId(), settings)
	if err != nil {
		t.Fatal(err)
	}

	days := make([]string, 30)
	for index := range days {
		days[index] = time.Date(2026, time.January, 2+index, 0, 0, 0, 0, time.UTC).Format(time.DateOnly)
	}
	platform := settings.Connect.Platform.(sidecar.SidecarApiPlatform)
	transport := platform.ApiTransport()
	var attempts, requests atomic.Int32
	// Keep enrollment, bearer verification and every other route on the in-process test platform.
	withSpend := &testMcpSpendPlatform{SidecarApiPlatform: platform, roundTrip: func(request *http.Request) (*http.Response, error) {
		if request.URL.Path != "/compute/spend" {
			return transport.RoundTrip(request)
		}
		attempts.Add(1)
		network, _, _, ok := device.Api.TokenClient(strings.TrimPrefix(request.Header.Get("Authorization"), "Bearer "))
		by := request.URL.Query().Get("by")
		if !ok || network != admission.NetworkId() || request.Method != http.MethodGet || request.URL.Query().Get("days") != "30" ||
			(by != "model" && by != "provider") {
			return nil, errors.New("unexpected Spend request")
		}
		requests.Add(1)
		data, err := json.Marshal(map[string]any{
			"by": by, "days": days, "first_charge_day": days[0], "held_nano_usd": 17, "update_time_ms": 1, "lines": []any{},
		})
		if err != nil {
			return nil, err
		}
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"application/json"}},
			Body: io.NopCloser(strings.NewReader(string(data))),
		}, nil
	}}
	restartSettings, connectSettings := *settings, *settings.Connect
	connectSettings.Platform = withSpend
	restartSettings.Connect = &connectSettings
	device.Settings = &restartSettings
	if err := device.Restart(); err != nil {
		t.Fatal(err)
	}
	if err := device.AwaitState(ctx, sidecar.SidecarStateOnline); err != nil {
		t.Fatal(err)
	}
	core := device.Sidecar()
	identity := core.Identity()
	if identity == nil || identity.NetworkId != admission.NetworkId() {
		t.Fatal("the hosted Sidecar is not enrolled in the test network")
	}
	owner := admission.Owner()
	admission.AdmitSidecar(owner, identity, owner.MemberId, 0)
	hostedDevice := &sidecartest.AdmissionDevice{SidecarId: identity.SidecarId, MemberId: owner.MemberId}
	if !admission.Consented(hostedDevice, owner.MemberId) {
		t.Fatal("the real admission must consent this hosted device")
	}
	follower := admission.Follower()
	t.Cleanup(follower.Close)
	removeAuthority := core.InstallAuthority(follower.Authority())
	t.Cleanup(removeAuthority)
	acl, err := follower.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	engine := sidecar.NewAclEngine(identity.SidecarId, nil, nil, nil)
	if err := engine.Install(acl, nil); err != nil {
		t.Fatal(err)
	}
	hosted := McpNetworkOf(core, engine).(*mcpSidecarNetwork)
	catalog := NewMcpCatalog(settings.Mcp, net.Clock(), nil)
	addComputeTools(catalog)
	handler := catalog.tools[mcpToolComputeSpend].handler
	run := func(ctx context.Context, network McpToolNetwork, arguments string) (*gomcp.CallToolResult, error) {
		call := &McpCall{NetworkId: identity.NetworkId, Network: network}
		ctx = context.WithValue(ctx, mcpCallContextKey{}, call)
		return handler(ctx, &gomcp.CallToolRequest{Params: &gomcp.CallToolParamsRaw{
			Name: mcpToolComputeSpend, Arguments: json.RawMessage(arguments),
		}})
	}
	checkRefusal := func(result *gomcp.CallToolResult, err error, want *McpError) {
		t.Helper()
		var wire *jsonrpc.Error
		if result != nil || !errors.As(err, &wire) || wire.Code != want.Code || wire.Message != want.Message {
			t.Fatalf("shaped Spend release must return only its expected refusal, error %v", err)
		}
	}

	// The admission authority alone does not supply the host's model policy.
	result, err := run(ctx, hosted, `{"by":"provider"}`)
	checkRefusal(result, err, errMcpFloorUnknown)
	if attempts.Load() != 0 {
		t.Fatal("Spend reached transport without a verified model policy")
	}

	// Keep one invocation in the normal secret check while another independently releases its full envelope.
	enteredMatcher, releaseMatcher := make(chan struct{}), make(chan struct{})
	paused := &testMcpSpendNetwork{mcpSidecarNetwork: hosted, floorIdentity: identity, matched: func() {
		if requests.Load() != 1 {
			t.Error("the paused Spend result must reach transport before its matcher")
			return
		}
		close(enteredMatcher)
		select {
		case <-releaseMatcher:
		case <-ctx.Done():
		}
	}}
	type answer struct {
		result *gomcp.CallToolResult
		err    error
	}
	pausedAnswer := make(chan answer, 1)
	pausedCtx, stopPaused := context.WithCancel(ctx)
	defer stopPaused()
	go func() {
		result, err := run(pausedCtx, paused, `{"by":"model"}`)
		pausedAnswer <- answer{result: result, err: err}
	}()
	select {
	case <-enteredMatcher:
	case response := <-pausedAnswer:
		t.Fatalf("the first call did not reach result shaping: %v", response.err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	independent := &testMcpSpendNetwork{mcpSidecarNetwork: hosted, floorIdentity: identity}
	result, err = run(ctx, independent, `{"by":"provider"}`)
	if err != nil || result == nil {
		t.Fatalf("the independent consented call did not release: %v", err)
	}
	var envelope struct {
		Trust        McpTrust           `json:"trust"`
		Source       string             `json:"source"`
		MeteredBytes int64              `json:"metered_bytes"`
		Data         mcpComputeSpendOut `json:"data"`
	}
	data, structured := result.StructuredContent.(json.RawMessage)
	if !structured || json.Unmarshal(data, &envelope) != nil || envelope.Trust != McpTrustOwn || envelope.Source != "compute:spend" ||
		envelope.MeteredBytes != 0 || envelope.Data.View == nil || envelope.Data.View.By != sidecar.ComputeSpendByProvider ||
		envelope.Data.View.HeldNanoUsd != 17 || !slices.Equal(envelope.Data.View.Days, days) || envelope.Data.Text == "" ||
		len(result.Content) != 1 {
		t.Fatal("the consented catalog reply lost its recent Spend data or envelope")
	}
	if content, ok := result.Content[0].(*gomcp.TextContent); !ok || content.Text != string(data) {
		t.Fatal("the text and structured envelope differ")
	}
	stopPaused()
	close(releaseMatcher)
	select {
	case response := <-pausedAnswer:
		checkRefusal(response.result, response.err, errMcpComputeUnavailable)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	// The handler has staged text and typed data before the matcher runs. Removing the actual installed
	// authority at this boundary must discard both forms even though the Sidecar credential stays live.
	withdrawn := &testMcpSpendNetwork{mcpSidecarNetwork: hosted, floorIdentity: identity, matched: func() {
		if requests.Load() != 3 {
			t.Fatal("the final Spend result must reach transport before withdrawal")
		}
		removeAuthority()
	}}
	result, err = run(ctx, withdrawn, `{"by":"model"}`)
	checkRefusal(result, err, errMcpComputeNotConsentedDevice)
	if paused.floorReads.Load() != 2 || independent.floorReads.Load() != 2 || withdrawn.floorReads.Load() != 2 {
		t.Fatal("each Spend result needs its own initial and final model policy check")
	}
	current := core.Identity()
	if attempts.Load() != 3 || requests.Load() != 3 || current == nil || current.SidecarId != identity.SidecarId ||
		current.ClientId != identity.ClientId || current.Generation != identity.Generation {
		t.Fatal("three authorized reads must reach transport on the same credential before the release checks")
	}
}

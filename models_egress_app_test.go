//go:build !ios_extension && !sidecar_http && !js

// The app compiles one chosen link on signed state and mints the correct
// child. Automatic and device sessions keep using their own network checks.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/connect"
	"github.com/urnetwork/connect/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A standing route to the selected device is necessary even when other
// services can already reach exits by a policy selector.
func TestAppExitOnlySelectedRoute(t *testing.T) {
	net := newTestBridgeComputeExitsNet(t)
	policy := testBridgeCompilePolicy(t, net.log.State(), net.networkId, `{
        "tagOwners":{"tag:exit":["autogroup:admin"]},
        "grants":[{"src":["autogroup:member"],"dst":["autogroup:internet"],"via":["tag:exit"],"allow":["route"]}]
    }`, map[string]Id{"exit": net.exitTag})
	policy.rows.Suspensions = slices.Clone(net.log.State().aclRows.GetSuspensions())
	other := AclSelector{Kind: AclSelectorSidecar, Id: net.agents["exit b"].sidecarId}
	policy.local.Compute = net.policy(&other, nil, nil, "").Compute
	target := net.agents["exit a"].sidecarId
	local := net.computeLocal()
	compiled, link, err := compileModelExit(net.policyView(policy), local.SidecarId, target, local.Bindings)
	if err != nil {
		t.Fatal(err)
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(compiled.State.GetRules(), rules); err != nil {
		t.Fatal(err)
	}
	if len(rules.GetEntries()) != 0 || rules.GetEgress() != nil || len(rules.GetComputeExits()) != 1 ||
		Id(link.GetTargetSidecarId()) != target || !slices.Equal(compiled.LinkTargets, []Id{target}) {
		t.Fatalf("unexpected routes in the app compile: %v", rules)
	}
	for _, id := range []Id{net.peer.sidecarId, net.agents["draining"].sidecarId, net.agents["reset"].sidecarId, net.agents["suspended"].sidecarId} {
		if _, _, err := compileModelExit(net.policyView(policy), local.SidecarId, id, local.Bindings); !errors.Is(err, ErrServiceEgressUnavailable) {
			t.Fatalf("accepted denied or withdrawn exit %s: %v", id, err)
		}
	}
	if _, _, err := compileModelExit(net.policyView(policy), local.SidecarId, target, nil); !errors.Is(err, ErrServiceEgressUnavailable) {
		t.Fatalf("absent binding: %v", err)
	}
	policy.local.Compute.ModelEgress = AclComputeModelEgressDevice
	if _, _, err := compileModelExit(net.policyView(policy), local.SidecarId, target, local.Bindings); !errors.Is(err, ErrServiceEgressUnavailable) {
		t.Fatalf("device only: %v", err)
	}
}

// A bridge child cannot become a public egress window or a forwarding client.
func TestAppExitCredentials(t *testing.T) {
	sourceId := connect.NewId()
	for _, test := range []struct {
		reply string
		ok    bool
	}{
		{reply: `{"by_client_jwt":"synthetic-link","admin_refused":true,"strict_exp":true,"declares_no_egress":true}`, ok: true},
		{reply: `{"by_client_jwt":"synthetic-link","admin_refused":true,"strict_exp":true,"egress_window":true}`},
		{reply: `{"by_client_jwt":"synthetic-link","admin_refused":true,"strict_exp":true,"declares_no_egress":true,"forward_only":true}`},
		{reply: `{"by_client_jwt":"synthetic-link","admin_refused":true,"declares_no_egress":true}`},
	} {
		transport := answerWith(200, test.reply)
		api := newTestSidecarApi(t, transport)
		installTestDpopSigner(t, api)
		credentials := &sidecarEgressCredentials{api: api, bridgeLink: true}
		result, err := credentials.AuthNetworkClient(t.Context(), &connect.AuthNetworkClientArgs{SourceClientId: &sourceId, Description: sidecarEgressDeviceDescription, DeviceSpec: sidecarEgressDeviceSpec})
		if test.ok != (err == nil) || test.ok && result.ByClientJwt != "synthetic-link" {
			t.Fatalf("admission %t: %v", test.ok, err)
		}
		_, body := transport.onlyRequest(t)
		sent := map[string]any{}
		if json.Unmarshal(body, &sent) != nil || sent["declares_no_egress"] != true || sent["egress_window"] == true || sent["source_client_id"] != Id(sourceId).String() {
			t.Fatalf("wrong window mint: %s", body)
		}
	}
}

// A synthetic automatic exit, never making a lookup or dialing a host.
type testAppAutoLink struct {
	id Id
}

// The app's one public-provider window opens against the fixture client.
func (self *testAppAutoLink) OpenLink(ctx context.Context, args *SidecarEgressLinkArgs, receive connect.ReceivePacketFunction) (SidecarEgressLink, error) {
	return self, nil
}

// The window's subject.
func (self *testAppAutoLink) Source() connect.TransferPath {
	return connect.SourceId(connect.Id(self.id))
}

// This window uses an automatic public exit.
func (self *testAppAutoLink) ProvideMode() protocol.ProvideMode { return protocol.ProvideMode_Public }

// Decline every packet. Ownership stays with the caller.
func (self *testAppAutoLink) SendPacket(connect.TransferPath, protocol.ProvideMode, []byte, time.Duration) bool {
	return false
}

// The selected provider is immediately known.
func (self *testAppAutoLink) Exit() (Id, string, bool, <-chan struct{}) {
	return self.id, "", true, nil
}

// There is no remote process to join.
func (self *testAppAutoLink) Close() {}

// Both routes open through the app core's actual dialer with verified
// network facts and refuse before dial when the network is unknown.
func TestAppAutoAndDeviceOpen(t *testing.T) {
	local := testComputeSidecar()
	local.compute.Store(newSidecarComputeComponents(local, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(fetchComponentName, newFetchComponent, closeFetchComponent),
		newSidecarComputeRegistration(oauthComponentName, newOauthComponent, nil),
	}))
	egress, err := local.SidecarEgress()
	if err != nil {
		t.Fatal(err)
	}
	defer egress.Close()
	services, err := local.ServiceEgress()
	if err != nil {
		t.Fatal(err)
	}
	dialer := services.dialer.(*sidecarServiceEgressDialer)
	direct := dialer.direct.(*ServiceEgressDirect)
	id := NewId()
	egress.links = &testAppAutoLink{id: id}
	for _, mode := range []AclComputeEgress{AclComputeEgressDirect, AclComputeEgressAuto} {
		if _, err := dialer.Session(t.Context(), &ServiceEgressDialArgs{Egress: mode}); !errors.Is(err, ErrServiceEgressUnavailable) {
			t.Fatalf("unknown network %s: %v", mode, err)
		}
	}
	egress.network = testEgressNoNetwork{}
	direct.network = egress.network
	for _, mode := range []AclComputeEgress{AclComputeEgressDirect, AclComputeEgressAuto} {
		session, err := dialer.Session(t.Context(), &ServiceEgressDialArgs{Egress: mode})
		if err != nil {
			t.Fatalf("opening %s: %v", mode, err)
		}
		got, _ := session.Exit()
		session.Close()
		if mode == AclComputeEgressAuto && got != id || mode == AclComputeEgressDirect && got != (Id{}) {
			t.Fatalf("wrong exit for %s: %s", mode, got)
		}
	}
}

// The app waits for the named selector, preserving its name in the refusal.
// The same-network link never becomes an automatic or direct session.
func TestAppExitAwayFailsNamingIt(t *testing.T) {
	route := &testModelRoute{t: t, mode: AclComputeEgressExits, selector: "sidecar:" + NewId().String(), away: 100}
	dialer := route.dialer()
	start := dialer.clock.Now()
	_, err := dialer.open(t.Context(), &modelEgressRequest{choice: "exit:work", provider: PlanIdGrok, plan: true})
	var refused *ModelEgressUnavailable
	if !errors.As(err, &refused) || refused.Choice != "exit:work" || !strings.Contains(err.Error(), "exit:work") || dialer.clock.Now().Sub(start) != dialer.settings.EgressWaitMax || route.attempts == 0 {
		t.Fatalf("the app lost the chosen exit: %v", err)
	}
}

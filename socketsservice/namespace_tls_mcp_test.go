package socketsservice_test

import (
	"errors"
	"testing"

	"github.com/urnetwork/connect"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/socketsservice"
)

// The scene's sidecar as the network's MCP enclave, registering tls/443/mcp with no publish grant.
func (self *testTlsListenScene) mcpEnclavePublish() {
	self.setName("tls/443/mcp")
	self.facts.McpEnclaveSidecarIds = []connect.Id{self.sidecarId}
	self.view.grant = nil
}

// AGENT-27 (DESIGN-MCP.md §51.9; Q-AG-18, D-AG-15): only the network's MCP enclave registers tls/mcp, on 443, serving
// http, with a certificate and no grant; a device's daemon, a member holding a publish grant for the name, another
// port, raw, a suspended network and an enclave with no certificate are refused, and a scope's mcp is screened out.
func TestTlsListenAdmitsTheMcpNameOnlyForTheNetworksMcpEnclave(t *testing.T) {
	testTlsListenCases(t, []testTlsListenCase{
		{name: "the MCP enclave", mutate: func(scene *testTlsListenScene) {
			scene.mcpEnclavePublish()
		}, allow: true},
		{name: "the MCP enclave in a Community network on probation", mutate: func(scene *testTlsListenScene) {
			scene.mcpEnclavePublish()
			scene.facts.Tier = "free"
			scene.facts.Standing = sidecar.AbuseStandingProbation
		}, allow: true},
		{name: "a device's daemon", mutate: func(scene *testTlsListenScene) {
			scene.setName("tls/443/mcp")
		}},
		{name: "a member's device holding a public publish grant for the name", mutate: func(scene *testTlsListenScene) {
			scene.setName("tls/443/mcp")
			scene.view.grant = &sidecar.AclPublishGrant{
				GrantIds: [][]byte{[]byte("grant")},
				Audience: protocol.AclAudience_ACL_AUDIENCE_PUBLIC,
				AppMode:  protocol.AclAppMode_ACL_APP_MODE_HTTP,
			}
		}},
		{name: "another network's MCP enclave", mutate: func(scene *testTlsListenScene) {
			scene.mcpEnclavePublish()
			scene.facts.McpEnclaveSidecarIds = []connect.Id{testSocketId()}
		}},
		{name: "the MCP enclave on 8443", mutate: func(scene *testTlsListenScene) {
			scene.mcpEnclavePublish()
			scene.setName("tls/8443/mcp")
		}},
		{name: "the MCP enclave raw", mutate: func(scene *testTlsListenScene) {
			scene.mcpEnclavePublish()
			scene.check.Registration.AppMode = "raw"
		}},
		{name: "the MCP enclave with no certificate", mutate: func(scene *testTlsListenScene) {
			scene.mcpEnclavePublish()
			scene.facts.Certs = nil
		}},
		{name: "the MCP enclave in a suspended network", mutate: func(scene *testTlsListenScene) {
			scene.mcpEnclavePublish()
			scene.facts.Standing = sidecar.AbuseStandingSuspended
		}},
		{name: "a hosted MCP enclave", mutate: func(scene *testTlsListenScene) {
			scene.mcpEnclavePublish()
			scene.facts.HostedSidecarIds = []connect.Id{scene.sidecarId}
		}},
		{name: "a scope's mcp", mutate: func(scene *testTlsListenScene) {
			scene.setName("tls/443/mcp.team")
			scene.facts.ScopeLabels = []string{"team"}
			scene.facts.Certs[0].ScopePairs = []string{"team"}
		}},
		{name: "the MCP enclave under another host", mutate: func(scene *testTlsListenScene) {
			scene.mcpEnclavePublish()
			scene.setName("tls/443/agents")
			scene.view.grant = nil
		}},
	})
	// the MCP enclave's name asks no publish grant of the view, and with no facts is undecided, never passed
	scene := newTestTlsListenScene(t, nil)
	scene.mcpEnclavePublish()
	if err := scene.validate(); err != nil {
		t.Fatalf("the MCP enclave refused: %v", err)
	}
	if len(scene.view.askedNames) != 0 {
		t.Fatalf("the MCP enclave's name asked the view for %v", scene.view.askedNames)
	}
	undecided := newTestTlsListenScene(t, nil)
	undecided.mcpEnclavePublish()
	if err := undecided.hooks.ValidateListen(undecided.ctx, undecided.check); !errors.Is(err, socketsservice.ErrSocketListenUnavailable) {
		t.Fatalf("with no facts answered %v", err)
	}
}

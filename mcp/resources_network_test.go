//go:build !js && !ios && !android && !sdk_mobile_bind

// Which sessions hear of one network's change (resources.go's networks row): ur://acl/grants and ur://record/vault are
// every network's URIs, and an approval's says nothing of whose it is.

package mcp

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A daemon of several networks, a session's by its directory, as a project's .ur names it.
type testMcpProjectDaemon struct {
	*fakeMcpDaemon
	cwdNetworkIds map[string]sidecar.Id
}

func (self *testMcpProjectDaemon) ResolveNetwork(hello *sidecar.DaemonHello, network string) (sidecar.Id, error) {
	if networkId, ok := self.cwdNetworkIds[hello.Cwd]; ok && network == "" {
		return networkId, nil
	}
	return self.fakeMcpDaemon.ResolveNetwork(hello, network)
}

// A change in one network is told to the sessions that act there and to no other, and a session is refused another
// network's approval. An update that is no network's still reaches both.
func TestNetworkChangeReachesOnlyItsOwnSessions(t *testing.T) {
	env := newTestTeamToolEnv(t)
	approvalId := sidecar.NewId()
	env.team.approvals[approvalId] = &sidecar.ApprovalStatus{
		ApprovalId: approvalId, State: sidecar.ApprovalStatusPending, NotAfter: env.clock.Now().Add(time.Hour), Uses: 1,
	}
	otherId, other := env.daemon.host(t, sidecar.SidecarStateOnline, env.clock)
	otherTeam := &fakeMcpTeamNetwork{
		fakeMcpToolNetwork: newFakeMcpToolNetwork(other, testToolCredential), approvals: map[sidecar.Id]*sidecar.ApprovalStatus{},
	}
	env.daemon.hostNetwork(otherId, otherTeam)
	server := NewMcpServer(&testMcpProjectDaemon{
		fakeMcpDaemon: env.daemon, cwdNetworkIds: map[string]sidecar.Id{"/own": env.networkId, "/other": otherId},
	}, env.server.settings)
	resources := NewMcpResources(t.Context(), server)
	addCoreMcpResources(resources)
	resources.Install()

	connect := func(cwd string) *testMcpConn {
		conn := startTestMcpConn(t, server, &sidecar.DaemonHello{Mode: sidecar.DaemonModeMcp, Cwd: cwd})
		conn.initialize("2025-11-25")
		if response := conn.call("resources/subscribe", map[string]any{"uri": McpAclGrantsUri}); response.Error != nil {
			t.Fatalf("subscribe in %s: %s", cwd, response.Error.Message)
		}
		return conn
	}
	own, others := connect("/own"), connect("/other")
	uri := McpApprovalUri(approvalId)
	if response := own.call("resources/subscribe", map[string]any{"uri": uri}); response.Error != nil {
		t.Fatalf("its own network's approval: %s", response.Error.Message)
	}
	if response := others.call("resources/subscribe", map[string]any{"uri": uri}); response.Error == nil || !strings.Contains(response.Error.Message, "no approval") {
		t.Fatalf("another network's approval: %+v", response.Error)
	}

	resources.notifyNetwork(env.networkId, McpAclGrantsUri)
	resources.notifyNetwork(env.networkId, uri)
	testAwaitResourceUpdated(t, own, uri)
	testAwaitResourceUpdated(t, own, McpAclGrantsUri)
	// each update waits for its sends, so a later one that reaches the other session follows all it was told
	if err := resources.Updated(t.Context(), McpAclGrantsUri); err != nil {
		t.Fatal(err)
	}
	testAwaitResourceUpdated(t, others, McpAclGrantsUri)
	if uris := testResourceUpdates(others); !slices.Equal(uris, []string{McpAclGrantsUri}) {
		t.Errorf("the other network's session was told of %v, want the last update alone", uris)
	}
}

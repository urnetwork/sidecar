//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// The private tools for assistants outside URnetwork in an app that runs its network's Sidecar itself and has no daemon: a
// Mac's, whose sandbox keeps it from one (DESIGN-MCP.md §51.9; owner decisions 1597 and 1648). It is what the daemon
// serves on Windows and Linux: the same server, tools, session, recording and rules, over that one Sidecar.
//
//	opens   nothing before the person turned it on at this computer (sidecar's assistant_server.go), and no port of the
//	        computer ever
//	mode    outside assistants alone: no session of a person's own agent, no hook and no process comes in here
//	bridge  a bridge's tools answer unavailable, since the app holds none for its server
//	files   no instruction file and no `.ur` of the person's home is read
//	lasts   while the app runs

package mcp

import (
	"context"
	"sync"
	"time"

	"github.com/urnetwork/sidecar"
)

// How long the end waits for the calls that are being recorded.
const ownAssistantsCloseTimeout = 5 * time.Second

// The app as the server reads it: one Sidecar, and its network alone.
type ownMcpDaemon struct {
	running *sidecar.Sidecar
}

// See McpDaemon. A name is the network's id, or its own label or alias.
func (self *ownMcpDaemon) ResolveNetwork(hello *sidecar.DaemonHello, network string) (sidecar.Id, error) {
	networkId := self.running.NetworkId()
	if networkId == nil {
		return sidecar.Id{}, &sidecar.DaemonNetworkError{Reason: "none"}
	}
	if network == "" || sidecar.ToolIdNames(network, *networkId) {
		return *networkId, nil
	}
	if labels, err := self.running.NetworkLabels(); err == nil {
		for _, row := range labels.Networks() {
			if row.NetworkId == *networkId && (network == row.Label || network == row.Alias) {
				return *networkId, nil
			}
		}
	}
	return sidecar.Id{}, &sidecar.DaemonNetworkError{Reason: "unknown", Networks: []string{networkId.String()}}
}

// See McpDaemon.
func (self *ownMcpDaemon) Network(networkId sidecar.Id) (McpNetwork, bool) {
	if own := self.running.NetworkId(); own == nil || *own != networkId {
		return nil, false
	}
	return &mcpSidecarNetwork{Sidecar: self.running, follow: true}, true
}

// See McpDaemon.
func (self *ownMcpDaemon) Agent(hello *sidecar.DaemonHello) (*sidecar.SidecarAgent, error) {
	if hello.Agent == "" {
		return nil, nil
	}
	agent, err := sidecar.ParseSidecarAgent(hello.Agent)
	if err != nil {
		return nil, err
	}
	return &agent, nil
}

// Serves outside assistants over running, the app's own Sidecar with settings, until ctx ends, the Sidecar closes or the
// answer is called.
func ServeOwnAssistants(ctx context.Context, running *sidecar.Sidecar, settings *sidecar.SidecarSettings) func() {
	ctx, cancel := context.WithCancel(ctx)
	server := NewMcpServer(&ownMcpDaemon{running: running}, NewMcpServerSettings(settings, sidecar.Version))
	ingest := NewIngest(&IngestArgs{Server: server, Record: settings.Record})
	catalog := NewDaemonMcpCatalog(server, ingest)
	catalog.Install(server)
	InstallMcpCatalogPlaceholders(catalog, server)
	NewDaemonMcpResources(ctx, server).Install()
	end := running.FollowAssistants(ctx, NewMcpAssistants(server))
	return sync.OnceFunc(func() {
		end()
		cancel()
		closeCtx, closed := context.WithTimeout(context.Background(), ownAssistantsCloseTimeout)
		defer closed()
		ingest.Close(closeCtx)
	})
}

// Assistants outside URnetwork on ur daemon (DESIGN-MCP.md §51.9; owner decisions 1593, 1596 and 1597): each network's Sidecar
// serves the private tools at this computer's own address (sidecar's assistant_server.go) once the person turned that on
// here, with the tools of the daemon's one MCP server.
package cli

import (
	"context"
	"net/http"
	"sync/atomic"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// The daemon's tools for the networks' servers, which start before the MCP server stands.
type urAssistantTools struct {
	tools atomic.Pointer[mcp.McpAssistants]
}

func (self *urAssistantTools) serve(tools *mcp.McpAssistants) {
	self.tools.Store(tools)
}

// See sidecar.AssistantTools.
func (self *urAssistantTools) ServeAssistant(w http.ResponseWriter, r *http.Request, access *sidecar.AssistantAccess) {
	tools := self.tools.Load()
	if tools == nil {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "this computer is starting", http.StatusServiceUnavailable)
		return
	}
	tools.ServeAssistant(w, r, access)
}

// See sidecar.AssistantTools.
func (self *urAssistantTools) EndAssistant(approvalId sidecar.Id) {
	if tools := self.tools.Load(); tools != nil {
		tools.EndAssistant(approvalId)
	}
}

// Starts running's server of assistants, for whom running is signed in as: now, and again after a sign-in, since the daemon
// runs before the first one, and a sign-out ends whom it was for. The answer ends it. One that does not start leaves the
// network otherwise as it was, and the app says that this computer can't serve now.
func startUrAssistants(ctx context.Context, running *sidecar.Sidecar, tools sidecar.AssistantTools, log sidecar.Logger) func() {
	ctx, cancel := context.WithCancel(ctx)
	changed := make(chan struct{}, 1)
	unwatch := running.AddEventCallback(func(event sidecar.SidecarEvent) {
		if event.Kind == sidecar.SidecarEventState {
			select {
			case changed <- struct{}{}:
			default:
			}
		}
	})
	served, end := (*sidecar.SidecarIdentity)(nil), func() {}
	follow := func() {
		identity := running.Identity()
		if identity != nil && served != nil && identity.NetworkId == served.NetworkId && identity.SidecarId == served.SidecarId || identity == nil && served == nil {
			return
		}
		end()
		served, end = nil, func() {}
		if identity == nil {
			return
		}
		remove, err := running.ServeAssistants(ctx, tools)
		if err != nil {
			log.Warningf("[ur]starting the server of outside assistants: %s", err)
			return
		}
		served, end = identity, remove
	}
	follow()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { end() }()
		for {
			select {
			case <-changed:
				follow()
			case <-ctx.Done():
				return
			}
		}
	}()
	return func() {
		unwatch()
		cancel()
		<-done
	}
}

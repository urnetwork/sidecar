// Assistants outside URnetwork on ur daemon (DESIGN-MCP.md §51.30; owner decisions 1593, 1596 and 1597): each network's Sidecar
// serves the private tools at this computer's own address (sidecar's assistant_server.go) once the person turned that on
// here, with the tools of the daemon's one MCP server.
package cli

import (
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

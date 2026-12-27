// What the daemon's MCP server tells its sessions of (§16.5): each hosted network's approvals, config and record are
// watched for the resources its agents subscribe to, from the build of the network's bridge, which installs the approval
// gate, until the bridge ends. A follower that takes another's place builds the bridge again, and the watches with it.

package cli

import (
	"sync"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
)

// The watches of the daemon's networks. A network's bridge may be built before the daemon's MCP server has its
// resources: its watch then starts as serve gives them. Nil watches nothing, as where no MCP server runs.
type urMcpWatches struct {
	stateLock sync.Mutex
	resources *mcp.McpResources
	// those that wait for the resources
	waiting []*urMcpWatch
}

// One network's watch.
type urMcpWatch struct {
	networkId sidecar.Id
	sources   *mcp.McpNetworkSources

	// orders the start and the end; no source's callback takes it
	stateLock sync.Mutex
	stop      func()
	ended     bool
}

// Takes the MCP server's resources, and starts what waited for them.
func (self *urMcpWatches) serve(resources *mcp.McpResources) {
	waiting := func() []*urMcpWatch {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.resources = resources
		waiting := self.waiting
		self.waiting = nil
		return waiting
	}()
	for _, watch := range waiting {
		watch.start(resources)
	}
}

// Watches a hosted network until the answer is called.
func (self *urMcpWatches) watch(networkId sidecar.Id, running *sidecar.Sidecar, client *sidecar.ConfigClient) func() {
	if self == nil {
		return func() {}
	}
	sources := &mcp.McpNetworkSources{Config: client}
	if gate, err := running.ApprovalGate(); err == nil {
		sources.Approvals = gate.Inbox()
	}
	if projection, err := running.RecordProjection(); err == nil {
		sources.Record = projection
	}
	watch := &urMcpWatch{networkId: networkId, sources: sources}
	resources := func() *mcp.McpResources {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.resources == nil {
			self.waiting = append(self.waiting, watch)
		}
		return self.resources
	}()
	if resources != nil {
		watch.start(resources)
	}
	return watch.end
}

func (self *urMcpWatch) start(resources *mcp.McpResources) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.ended {
		self.stop = resources.WatchNetwork(self.networkId, self.sources)
	}
}

func (self *urMcpWatch) end() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.ended = true
	if self.stop != nil {
		self.stop()
		self.stop = nil
	}
}

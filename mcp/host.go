//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// What a tool reads of the network a call acts on, beyond McpNetwork's state, runs and spool (server.go): McpNetwork
// as tools see it (MCP.md's seam table). Every tool call needs §8's local allow for the session's subject (owner
// decision 6), the sidecar itself, since in-daemon agents share their sidecar's grants (§5.5); the repo kinds McpGuard
// judges; and the credentials no result may carry (I-7).
//
// DaemonOf uses the hosted Sidecar's standing config follower and its attached EVS component. Hosts that already
// own these dependencies may pass them directly through McpNetworkOf, McpTeamNetworkOf or McpEvsNetworkOf.
//
// McpCallSink is where every W call goes as a tool_call entry, source observed, once it ends: Ingest.RecordMcpCall
// (ingest_tools.go) is one.

package mcp

import (
	"context"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// One network as a tool reads it. Safe for concurrent use.
type McpToolNetwork interface {
	McpNetwork
	// Who the network's calls act as: the sidecar, every in-daemon agent sharing its grants. Nil before enrollment.
	Identity() *sidecar.SidecarIdentity
	// Whether a policy is installed: §8.9's engine holds a verified state. Every call is refused while none is.
	PolicyInstalled() bool
	// §8.9's local check of one grant for this sidecar at now: AclEngine.Check. False while no policy is installed.
	Allow(action protocol.AclAction, resource sidecar.AclResource, now time.Time) (check sidecar.AclCheck, installed bool)
	// A repo's kind at the installed state, UNSPECIFIED for one it does not hold or before a policy installs.
	RepoKind(repoId sidecar.Id) protocol.RepoKind
	// The credentials no result may carry, read now; an error while Locked or unenrolled.
	SecretMatcher() (*sidecar.SecretMatcher, error)
	// The secrets a write to a repo other people read is refused for: every match the person has not kept.
	ScanSharedWrite(text []byte) ([]sidecar.RedactMatch, error)
}

// One grant a call needs from §8's local evaluation: the action on the resource, for the session's subject.
type McpAccess struct {
	Action   protocol.AclAction
	Resource sidecar.AclResource
}

// Where every W call is recorded once it ends: name, its arguments and result as sent, its times, and its error, nil
// for a success. Implementations redact before they keep anything and never block the call (Ingest.RecordMcpCall).
type McpCallSink interface {
	RecordMcpCall(ctx context.Context, call *McpCall, toolName string, arguments []byte, result []byte, startedMillis int64, endedMillis int64, callErr error)
}

// The network a call reads through tools, false when it is no McpToolNetwork.
func mcpToolNetworkOf(call *McpCall) (McpToolNetwork, bool) {
	if call == nil || call.Network == nil {
		return nil, false
	}
	network, ok := call.Network.(McpToolNetwork)
	return network, ok
}

// A hosted Sidecar and its network's engine as tools read them.
type mcpSidecarNetwork struct {
	*sidecar.Sidecar
	// Daemon views follow component lifetimes. Other hosts supply their fixed dependencies directly.
	follow bool
	engine *sidecar.AclEngine
	config *sidecar.ConfigClient
	evs    *sidecar.EvsClient
}

// The tool view of hosted, its local allow and repo kinds from engine, whose installed state ACL's follower keeps.
func McpNetworkOf(hosted *sidecar.Sidecar, engine *sidecar.AclEngine) McpToolNetwork {
	return &mcpSidecarNetwork{Sidecar: hosted, engine: engine}
}

// The policy and client of this hosted network at the time of the check.
func (self *mcpSidecarNetwork) policy() (*sidecar.AclEngine, *sidecar.ConfigClient) {
	if !self.follow {
		return self.engine, self.config
	}
	if follower := self.ConfigFollower(); follower != nil {
		return follower.StandingPolicy()
	}
	return nil, nil
}

// Whether the engine holds a state.
func (self *mcpSidecarNetwork) PolicyInstalled() bool {
	engine, _ := self.policy()
	return engine != nil && engine.State() != nil
}

// AclEngine.Check for the hosted sidecar, false before a state installs or before enrollment.
func (self *mcpSidecarNetwork) Allow(action protocol.AclAction, resource sidecar.AclResource, now time.Time) (sidecar.AclCheck, bool) {
	identity := self.Identity()
	engine, _ := self.policy()
	if engine == nil || engine.State() == nil || identity == nil {
		return sidecar.AclCheck{}, false
	}
	return engine.Check(sidecar.AclSidecarSubject(identity.SidecarId), action, resource, now), true
}

// The installed state's repo row's kind.
func (self *mcpSidecarNetwork) RepoKind(repoId sidecar.Id) protocol.RepoKind {
	engine, _ := self.policy()
	if engine == nil {
		return protocol.RepoKind_REPO_KIND_UNSPECIFIED
	}
	state := engine.State()
	if state == nil {
		return protocol.RepoKind_REPO_KIND_UNSPECIFIED
	}
	return state.Repo(repoId).GetKind()
}

// The remote and held main mode for each repo this listing may expose.
func (self *mcpSidecarNetwork) EvsRepoRemotes(kinds map[sidecar.Id]protocol.RepoKind) map[sidecar.Id]sidecar.EvsRepoRemote {
	return self.Sidecar.EvsRepoRemotes(self.evsClient(), kinds)
}

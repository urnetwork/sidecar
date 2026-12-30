//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// go_build and go_run over MCP (DESIGN-COMPUTE §58.6, §15.2; D-WASM-9): an agent in another maker's harness on a person's
// own device builds a folder of Go and runs the file, by the same names, arguments and answers as the Harness's tools
// (sidecar's go_apps_agent_tool.go) and under the same rules (go_apps_agent.go):
//
//	session  one whose harness's run ur knows, on the person's own computer: never an assistant's from outside, one in the
//	         agents' container, or one that no hook has bound to a run
//	run      the nearest run above the session, with the taint and marks of every one (sidecar's go_app_agent_outside.go).
//	         The Go app is refused limited_use data where the harness's model calls don't pass the gateway
//	tools    what this server gives a session for files and mail. It has no tool that publishes as a Go app would
//	tier     W, the Go app's own acts each at their own, so go_run may act
//	time     within one call's. A build that takes longer goes on, and another call waits for it again. A run doesn't: ur go
//	         run in a shell has no such limit
//
//	floor    a program prints the network's files and a fault quotes the source, so both stand under the model rules as
//	         evs_read does (read_floor.go): a harness that may read nothing gets neither
//
// What a tainted run's app printed, or its build, is untrusted. Errors are constant texts.

package mcp

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

var (
	errMcpGoAppUnavailable = NewMcpError(McpCodeUnavailable,
		"no Go app can be built and run through this session: that takes the URnetwork app or ur daemon on the person's own computer", false)
	errMcpGoAppNoRun = NewMcpError(McpCodeRefused,
		"a Go app runs in your own run, and this session belongs to none that ur knows: your person sets the hooks up with ur install", false)
	errMcpGoAppNoSource = NewMcpError(McpCodeInvalidArguments, "that folder has no go.mod, or its repo keeps no Go app", false)
	errMcpGoAppFailed   = NewMcpError(McpCodeFailed, "the Go app couldn't be built or run", true)
	// it ran while the floor or the session's gateway handle changed
	errMcpFloorGoAppRan = NewMcpError(McpCodeRefused, "model_refused: the Go app ran, and what it printed is not returned, because the model policy or this session changed while it ran. Do not run it again for its output: ask the person to run ur status in their own terminal.", false)
)

// go_run's text: constant (D-MCP-3).
const mcpGoRunDescription = sidecar.HarnessGoRunDescription + " It is ended after timeout_s seconds, and after half a minute at the latest: " +
	"one that takes longer runs with ur go run in a shell."

// The repo tools that a Go app's calls need, which this server gives every session on the person's computer.
var mcpGoAppTools = []string{sidecar.HarnessToolEvsRead, sidecar.HarnessToolEvsList, sidecar.HarnessToolEvsWrite, sidecar.HarnessToolEvsDelete, "mail_send"}

// The Go apps of a network on this device: *sidecar.GoApps.
type mcpGoApps interface {
	ServesAgents() bool
	BuildAndWaitForAgent(ctx context.Context, key string, wait time.Duration, agent *sidecar.GoAppAgentRun) (*sidecar.GoAppBuild, error)
	RunAndWaitForAgent(ctx context.Context, key string, sha256 string, timeout time.Duration, agent *sidecar.GoAppAgentRun) (*sidecar.GoAppAgentEnd, error)
}

// A network whose device builds and runs Go apps.
type mcpGoAppNetwork interface {
	mcpGoApps() (mcpGoApps, error)
	GoAppAgentRun(ctx context.Context, args *sidecar.GoAppOutsideRun) (*sidecar.GoAppAgentRun, error)
}

var _ mcpGoAppNetwork = (*mcpSidecarNetwork)(nil)

// See mcpGoAppNetwork.
func (self *mcpSidecarNetwork) mcpGoApps() (mcpGoApps, error) {
	return self.Sidecar.GoApps()
}

// go_build's arguments.
type mcpGoBuildIn struct {
	Repo string `json:"repo,omitempty" jsonschema:"the repo's name or id"`
	Path string `json:"path,omitempty" jsonschema:"the folder, as /evs/<repo>/<path> or inside repo, left out for its root"`
}

// go_run's arguments.
type mcpGoRunIn struct {
	Repo     string `json:"repo,omitempty" jsonschema:"the repo's name or id"`
	Path     string `json:"path,omitempty" jsonschema:"the folder, as /evs/<repo>/<path> or inside repo, left out for its root"`
	Sha256   string `json:"sha256" jsonschema:"the file's, from go_build"`
	TimeoutS int    `json:"timeout_s,omitempty" jsonschema:"how many seconds it may run, at most what one call here has"`
}

// What both answer.
type mcpGoAppOut struct {
	Text string `json:"text"`
	// of a build that ended well
	Sha256 string `json:"sha256,omitempty"`
}

// Registers both.
func init() {
	registerMcpTools(func(catalog *McpCatalog, server *McpServer) {
		addGoAppTools(catalog)
	})
}

func addGoAppTools(catalog *McpCatalog) {
	access := func(call *McpCall, repo string, path string, actions ...protocol.AclAction) ([]McpAccess, error) {
		place, err := mcpGoAppPlace(call, repo, path)
		if err != nil {
			return nil, err
		}
		needs := []McpAccess{}
		for _, action := range actions {
			needs = append(needs, mcpEvsAccess(place.RepoId, action)...)
		}
		return needs, nil
	}
	targets := func(call *McpCall, repo string, path string, operations ...McpRepoOperation) ([]McpTarget, error) {
		place, err := mcpGoAppPlace(call, repo, path)
		if err != nil {
			return nil, err
		}
		touched := []McpTarget{}
		for _, operation := range operations {
			touched = append(touched, mcpEvsTarget(call, place.RepoId, operation, place.Path))
		}
		return touched, nil
	}
	AddTool(catalog, &McpToolSpec[mcpGoBuildIn]{
		Name: sidecar.HarnessToolGoBuild, Tier: McpTierWrite, Description: sidecar.HarnessGoBuildDescription,
		Targets: func(call *McpCall, in *mcpGoBuildIn) ([]McpTarget, error) {
			return targets(call, in.Repo, in.Path, McpRepoList, McpRepoRead, McpRepoWrite)
		},
		Access: func(call *McpCall, in *mcpGoBuildIn) ([]McpAccess, error) {
			return access(call, in.Repo, in.Path, protocol.AclAction_ACL_ACTION_READ, protocol.AclAction_ACL_ACTION_WRITE)
		},
	}, func(ctx context.Context, call *McpCall, in *mcpGoBuildIn, result *McpResult) (*mcpGoAppOut, error) {
		place, err := mcpGoAppPlace(call, in.Repo, in.Path)
		if err != nil {
			return nil, err
		}
		apps, agent, err := mcpGoAppAgentRun(ctx, call)
		if err != nil {
			return nil, err
		}
		if err := result.UnderReadFloor(ctx, nil); err != nil {
			return nil, err
		}
		result.SetSource("goapp")
		build, err := apps.BuildAndWaitForAgent(ctx, sidecar.GoAppKey(place.RepoId, place.Path), mcpGoAppWait(catalog.settings), agent)
		if err != nil {
			return nil, mcpGoAppError(err)
		}
		return mcpGoAppAnswer(ctx, call, agent, result, build.AgentText(), build.Sha256)
	})
	AddTool(catalog, &McpToolSpec[mcpGoRunIn]{
		Name: sidecar.HarnessToolGoRun, Tier: McpTierWrite, MayAct: true, Description: mcpGoRunDescription,
		Targets: func(call *McpCall, in *mcpGoRunIn) ([]McpTarget, error) {
			return targets(call, in.Repo, in.Path, McpRepoList, McpRepoRead)
		},
		Access: func(call *McpCall, in *mcpGoRunIn) ([]McpAccess, error) {
			return access(call, in.Repo, in.Path, protocol.AclAction_ACL_ACTION_READ)
		},
	}, func(ctx context.Context, call *McpCall, in *mcpGoRunIn, result *McpResult) (*mcpGoAppOut, error) {
		if _, err := mcpGoAppPlace(call, in.Repo, in.Path); err != nil {
			return nil, err
		}
		key, timeout, err := (&sidecar.GoAppRunArgs{Repo: in.Repo, Path: in.Path, Sha256: in.Sha256, TimeoutS: in.TimeoutS}).Read(call.evsPlaces())
		if err != nil {
			return nil, errMcpInvalidArguments
		}
		apps, agent, err := mcpGoAppAgentRun(ctx, call)
		if err != nil {
			return nil, err
		}
		if err := result.UnderReadFloor(ctx, errMcpFloorGoAppRan); err != nil {
			return nil, err
		}
		result.SetSource("goapp")
		wait := mcpGoAppWait(catalog.settings)
		if 0 < timeout {
			wait = min(wait, timeout)
		}
		end, err := apps.RunAndWaitForAgent(ctx, key, in.Sha256, wait, agent)
		if err != nil {
			return nil, mcpGoAppError(err)
		}
		return mcpGoAppAnswer(ctx, call, agent, result, end.AgentText(int(catalog.settings.ResultByteCount/2)), "")
	})
}

// The folder that a call names, as the evs tools read a place.
func mcpGoAppPlace(call *McpCall, repo string, path string) (*sidecar.EvsPlace, error) {
	place, err := (&sidecar.GoAppFolderArgs{Repo: repo, Path: path}).Place(call.evsPlaces())
	if errors.Is(err, sidecar.ErrGoAppRef) {
		return nil, NewMcpError(McpCodeInvalidArguments, err.Error(), false)
	}
	if err != nil {
		return nil, mcpPlaceError(err)
	}
	return place, nil
}

// How long a call may wait: what its own timeout leaves it, as harness_run_wait.
func mcpGoAppWait(settings *sidecar.SidecarMcpSettings) time.Duration {
	return max(time.Second, min(sidecar.GoAppAgentRunMaxTimeout, settings.CallTimeout-mcpHarnessRunSettingsOf(settings).WaitCallMargin))
}

// The call's Go apps and its run, as a Go app of its is held to it.
func mcpGoAppAgentRun(ctx context.Context, call *McpCall) (mcpGoApps, *sidecar.GoAppAgentRun, error) {
	if call == nil || call.Session == nil {
		return nil, nil, errMcpGoAppNoRun
	}
	network, ok := call.Network.(mcpGoAppNetwork)
	if !ok {
		return nil, nil, errMcpGoAppUnavailable
	}
	hello := call.Session.Hello()
	if call.Session.outside != nil || hello.FromContainer() {
		return nil, nil, errMcpGoAppUnavailable
	}
	apps, err := network.mcpGoApps()
	if err != nil || !apps.ServesAgents() {
		return nil, nil, errMcpGoAppUnavailable
	}
	agentId := mcpCallAgentId(call)
	if agentId == nil || !call.inHarnessRun(ctx) {
		return nil, nil, errMcpGoAppNoRun
	}
	label := ""
	if agent := call.Session.Agent(); agent != nil {
		label = agent.Label
	}
	run, err := network.GoAppAgentRun(ctx, &sidecar.GoAppOutsideRun{RunId: call.RunId, AgentId: *agentId, AgentName: label,
		Processes: call.Session.caller.ancestors, Tools: slices.Clone(mcpGoAppTools), Ended: call.Session.isOver})
	if err != nil {
		return nil, nil, errMcpGoAppNoRun
	}
	return apps, run, nil
}

// Whether the session has ended.
func (self *McpSession) isOver() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.ended
}

// The answer of a call, fenced where the run is tainted: what a build or a Go app says there can be somebody else's.
func mcpGoAppAnswer(ctx context.Context, call *McpCall, agent *sidecar.GoAppAgentRun, result *McpResult, text string, sha256 string) (*mcpGoAppOut, error) {
	if agent.Run.LimitedUse() {
		if err := result.MarkLimitedUse(ctx); err != nil {
			return nil, err
		}
	}
	if agent.Run.Tainted() || call.Tainted() {
		if err := result.Untrusted(ctx); err != nil {
			return nil, err
		}
		text = result.Fence(text)
	}
	return &mcpGoAppOut{Text: text, Sha256: sha256}, nil
}

// A core refusal as this server answers it. Its words are the core's own, but for a failure's, which can hold a program's.
func mcpGoAppError(err error) error {
	refusal := &sidecar.GoAppRefusal{}
	switch {
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.As(err, &refusal) && refusal.Id != sidecar.GoAppRefusedFailed:
		return NewMcpError(McpCodeRefused, refusal.Text, false)
	case errors.Is(err, sidecar.ErrGoAppUnknown):
		return errMcpGoAppNoSource
	case errors.Is(err, sidecar.ErrGoAppNoEngine), errors.Is(err, sidecar.ErrGoAppUnavailable):
		return errMcpGoAppUnavailable
	case errors.Is(err, sidecar.ErrHarnessRunInvalid):
		return errMcpGoAppNoRun
	}
	return errMcpGoAppFailed
}

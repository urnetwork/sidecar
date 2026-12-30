//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// harness_run's way to another of the person's devices (DESIGN-MCP.md §51.11; D-AG-24): the target every daemon's server
// has from its start. It names the device to this one's Harness, which starts the run there with all its checks
// (Harness.StartRemoteSubagent), and it lives here because two things are the session's: the approvals, bound to the call
// that asks, and the end, since a run elsewhere ends with the session that asked for it.
//
// The network's MCP enclave has no target: nothing in a network serves one. A run is never put on the person's own cloud
// computer in its place, which is another computer than the call named; "enclave:<name>" names one of those.

package mcp

import (
	"context"
	"errors"
	"time"

	"github.com/urnetwork/sidecar"
)

// The targets of a server on which none are set.
func newMcpDeviceTargets() *McpSubagentTargets {
	return &McpSubagentTargets{Device: func(call *McpCall, device string) (McpSubagentTarget, error) {
		network, ok := call.Network.(mcpHarnessNetwork)
		if !ok {
			return nil, errMcpHarnessUnavailable
		}
		harness, err := network.Harness()
		if err != nil || harness == nil {
			return nil, errMcpHarnessUnavailable
		}
		return &mcpDeviceTarget{harness: harness, session: call.Session}, nil
	}}
}

// One run on another device, through this device's Harness.
type mcpDeviceTarget struct {
	harness *sidecar.Harness
	session *McpSession
	// set by Start, before anything else is asked of the target
	subagent *sidecar.HarnessRemoteSubagent
}

// See McpSubagentTarget.
func (self *mcpDeviceTarget) Start(ctx context.Context, start *McpSubagentStart) (string, error) {
	subagent, err := self.harness.StartRemoteSubagent(ctx, &sidecar.HarnessRemoteSubagentStart{Asker: start.Record, On: start.Request.On,
		Model: start.Request.Model, Task: start.Request.Task, Authorize: start.Authorize})
	if err != nil {
		return "", mcpDeviceRunError(err)
	}
	self.subagent = subagent
	runId := subagent.RunId().String()
	if self.session != nil {
		forget := self.session.atEnd(func() { subagent.Stop(context.Background()) })
		go func() {
			<-subagent.Done()
			forget()
		}()
	}
	return runId, nil
}

// See McpSubagentTarget.
func (self *mcpDeviceTarget) Wait(ctx context.Context, runId string, timeout time.Duration) (*sidecar.HarnessSubagentProgress, error) {
	if self.subagent == nil {
		return nil, errMcpHarnessUnknownRun
	}
	return self.subagent.Wait(ctx, timeout)
}

// See McpSubagentTarget. The approval is the present call's, whoever started the run in the session.
func (self *mcpDeviceTarget) Steer(ctx context.Context, runId string, text string, followUp bool) error {
	call, _ := ctx.Value(mcpCallContextKey{}).(*McpCall)
	if self.subagent == nil || call == nil {
		return errMcpHarnessUnknownRun
	}
	return mcpDeviceRunError(self.subagent.Steer(ctx, text, followUp, mcpHarnessAuthorize(call)))
}

// See McpSubagentTarget.
func (self *mcpDeviceTarget) Stop(ctx context.Context, runId string) error {
	if self.subagent == nil {
		return errMcpHarnessUnknownRun
	}
	return self.subagent.Stop(ctx)
}

// What the other device's answers say to a session. Each says what the agent does next, and none repeats what the call
// or the other device sent.
var (
	errMcpDeviceUnknown = NewMcpError(McpCodeRefused,
		"your person has no other device with this name or id. on takes a device's name or id, or enclave:<name> for one of their cloud computers; leave it out to run on this device", false)
	errMcpDeviceNamed = NewMcpError(McpCodeRefused,
		"two of your person's devices have this name: name the one you mean by its id", false)
	errMcpDeviceHere = NewMcpError(McpCodeRefused,
		"that is this device: leave on out to run here", false)
	errMcpDeviceNotAllowed = NewMcpError(McpCodeRefused,
		"the network's rules don't let this device start agents on that one: run it here, or ask your person to change the rules", false)
	errMcpDeviceNotStanding = NewMcpError(McpCodeRefused,
		"agents start on another device only between two of your person's own devices, and one of the two isn't theirs or can't take part now", false)
	errMcpDeviceOffline = NewMcpError(McpCodeUnavailable,
		"that device doesn't answer: it is off, asleep or offline. Nothing was started; try again later, or run it here", true)
	errMcpDeviceOutdated = NewMcpError(McpCodeRefused,
		"that device ended the link without an answer, as an older version of Sidecar does. Nothing was started; ask your person to update Sidecar there", false)
	errMcpDeviceRefused = NewMcpError(McpCodeRefused,
		"that device refused the run, and nothing was started: its rights may have changed since. Ask your person to look at both devices", false)
	errMcpDeviceModel = NewMcpError(McpCodeRefused,
		"that device can't use this model for the run: name another", false)
	errMcpDeviceBudget = NewMcpError(McpCodeRefused,
		"your agent's budget has no room for a run on this model: name one that costs less, or ask your person to raise the budget", false)
	errMcpDeviceDenied = NewMcpError(McpCodeRefused,
		"your person said no to this, and nothing was sent: don't ask for the same again", false)
	errMcpDeviceUnapproved = NewMcpError(McpCodeRefused,
		"the approval for this can't be used, and nothing was sent: it ran out, was taken back, or the network's rules refuse the action", false)
	errMcpDeviceRepeated = NewMcpError(McpCodeRefused,
		"the approval for exactly this was used a moment ago. If you want it done once more, ask again in a minute", true)
	errMcpDeviceMarks = NewMcpError(McpCodeRefused,
		"your session has read private or limited content since this run started, and the run isn't held to that: nothing was sent. Start another run for what comes next", false)
	errMcpDeviceUnavailable = NewMcpError(McpCodeUnavailable,
		"this device can't reach your person's other devices now, and nothing was started: try again, or run it here", true)
	errMcpDeviceUnheard = NewMcpError(McpCodeFailed,
		"the link to that device was lost before it said that it had the text: the run there has ended", false)
	errMcpHarnessNoEnclave = NewMcpError(McpCodeRefused,
		"this network has no MCP enclave that runs tasks. on takes the name or id of another of your person's devices, or enclave:<name> for one of their cloud computers; leave it out to run on this device", false)
)

// An error of a run elsewhere as its tool answers it: a pending approval and a run that is over as they are.
func mcpDeviceRunError(err error) error {
	var pending *sidecar.ApprovalPendingError
	var remote *sidecar.HarnessRemoteSubagentError
	switch {
	case err == nil, errors.As(err, &pending), errors.Is(err, sidecar.ErrHarnessSubagentInvalid):
		return err
	case sidecar.HarnessRemoteSteerUnheard(err):
		return errMcpDeviceUnheard
	case !errors.As(err, &remote):
		return errMcpDeviceUnavailable
	}
	switch remote.Code {
	case sidecar.HarnessRemoteSubagentUnknown:
		return errMcpDeviceUnknown
	case sidecar.HarnessRemoteSubagentNamed:
		return errMcpDeviceNamed
	case sidecar.HarnessRemoteSubagentHere:
		return errMcpDeviceHere
	case sidecar.HarnessRemoteSubagentDenied:
		if remote.Reason == sidecar.RemoteHarnessDeniedByDevice {
			return errMcpDeviceNotStanding
		}
		return errMcpDeviceNotAllowed
	case sidecar.HarnessRemoteSubagentOffline:
		return errMcpDeviceOffline
	case sidecar.HarnessRemoteSubagentOutdated:
		return errMcpDeviceOutdated
	case sidecar.HarnessRemoteSubagentRefused:
		return errMcpDeviceRefused
	case sidecar.HarnessRemoteSubagentDepth:
		return errMcpHarnessTooDeep
	case sidecar.HarnessRemoteSubagentModel:
		return errMcpDeviceModel
	case sidecar.HarnessRemoteSubagentDisclosure:
		return errMcpHarnessDisclosureRequired
	case sidecar.HarnessRemoteSubagentBudget:
		return errMcpDeviceBudget
	case sidecar.HarnessRemoteSubagentRepeated:
		return errMcpDeviceRepeated
	case sidecar.HarnessRemoteSubagentMarks:
		return errMcpDeviceMarks
	case sidecar.HarnessRemoteSubagentUnapproved:
		if remote.Reason == sidecar.SidecarRefusalDenied {
			return errMcpDeviceDenied
		}
		return errMcpDeviceUnapproved
	}
	return errMcpDeviceUnavailable
}

// A target's error at a wait, a steer or a stop: its own words where it has any.
func mcpHarnessTargetError(err error) error {
	var said *McpError
	if errors.As(err, &said) {
		return said
	}
	return errMcpHarnessUnavailable
}

// Has end run once the session is over, at once where it is already, and answers how to forget it.
func (self *McpSession) atEnd(end func()) func() {
	key := new(byte)
	closed := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.ended {
			return true
		}
		if self.ends == nil {
			self.ends = map[*byte]func(){}
		}
		self.ends[key] = end
		return false
	}()
	if closed {
		end()
	}
	return func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		delete(self.ends, key)
	}
}

// Runs what waits for the session's end, once.
func (self *McpSession) runEnds() {
	self.stateLock.Lock()
	ends := self.ends
	self.ends, self.ended = nil, true
	self.stateLock.Unlock()
	for _, end := range ends {
		go end()
	}
}

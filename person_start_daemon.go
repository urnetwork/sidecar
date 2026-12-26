//go:build !js && !ios && !android && !sdk_mobile_bind

// Which daemon calls start an act that lasts (person_start.go; owner decision 1472). The dispatch asks before the handler
// runs whether the person made the call (daemon_person_call.go), for each call anew. One that isn't theirs, or that nobody
// can tell from an agent's, files its request as before, and another device or a key approves it.

package sidecar

import "context"

// The kinds of act that a method's call starts, by method. A method that files one of these for a person and has no row here
// files it without the mark.
var daemonMethodStarts = map[string][]SidecarActionKind{
	"approvals.take_back":      {SidecarActionEgressChange},
	"bridge.activate":          {SidecarActionForward},
	"bridge.egress":            {SidecarActionEgressChange},
	"bridge.expose":            {SidecarActionExpose},
	"bridge.forward":           {SidecarActionForward},
	"bridge.share":             {SidecarActionExpose},
	"bridge.use_share":         {SidecarActionForward},
	"compute.budget.raise":     {SidecarActionComputeBudgetRaise},
	"enclave.egress":           {SidecarActionEgressChange},
	"goapps.answer":            {SidecarActionPublish},
	"harness.respond_ui":       {SidecarActionComputeBudgetRaise},
	"id.create":                {SidecarActionAliasCreate},
	"program.schedule":         {SidecarActionProgramSchedule},
	"program.share":            {SidecarActionProgramShare},
	"program.template.install": {SidecarActionProgramSchedule},
	"socket.listen":            {SidecarActionListen},
	"threads.apply":            {SidecarActionThreadsFinish},
	"tls.name_publish":         {SidecarActionPublish},
	"tls.publish":              {SidecarActionPublish},
	"tls.set_sign_in":          {SidecarActionPublish},
}

// ctx for method's handler: with the mark of what the call starts where the person made it.
func (self *Daemon) personStartContext(ctx context.Context, method string, call *DaemonCall) context.Context {
	kinds := daemonMethodStarts[method]
	if len(kinds) == 0 || !self.personCalls(ctx, call) {
		return ctx
	}
	return WithPersonStart(ctx, kinds...)
}

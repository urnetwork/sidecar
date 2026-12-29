//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// Which daemon calls start an act that lasts (person_start.go; owner decision 1472). The dispatch asks before the handler
// runs whether the person made the call (daemon_person_call.go), for each call anew. One that isn't theirs, or that nobody
// can tell from an agent's, files its request as before, and another device or a key approves it.

package sidecar

import (
	"context"
	"slices"
)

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
	"mail.tls.allow":           {SidecarActionMailTlsUnauthenticated},
	"program.schedule":         {SidecarActionProgramSchedule},
	"program.share":            {SidecarActionProgramShare},
	"program.template.install": {SidecarActionProgramSchedule},
	"socket.listen":            {SidecarActionListen},
	"threads.apply":            {SidecarActionThreadsFinish},
	"tls.name_publish":         {SidecarActionPublish},
	"tls.publish":              {SidecarActionPublish},
	"tls.set_sign_in":          {SidecarActionPublish},
}

// The kinds of single act that a method's call presses. The mark lets nothing more through for them: it says whose press it
// is, which an earlier no doesn't hold back (person_start.go; owner decision 1482).
var daemonMethodPresses = map[string][]SidecarActionKind{
	"burner.create":            {SidecarActionAliasCreate},
	"burner.rotate":            {SidecarActionAliasCreate},
	"id.group_create":          {SidecarActionAliasCreate},
	"id.rm":                    {SidecarActionAliasDelete},
	"mail.forward":             {SidecarActionMail},
	"mail.on_approval.address": {SidecarActionAliasCreate},
	"mail.on_approval.send":    {SidecarActionMail},
	"mail.send":                {SidecarActionMail},
	"mail.unsubscribe":         {SidecarActionMailUnsubscribe},
}

// ctx for method's handler: with the mark of what the call starts or presses where the person made it.
func (self *Daemon) personStartContext(ctx context.Context, method string, call *DaemonCall) context.Context {
	kinds := slices.Concat(daemonMethodStarts[method], daemonMethodPresses[method])
	if len(kinds) == 0 || !self.personCalls(ctx, call) {
		return ctx
	}
	if call.waits != nil {
		ctx = WithPersonWaits(ctx, *call.waits...)
	}
	return WithPersonStart(ctx, kinds...)
}

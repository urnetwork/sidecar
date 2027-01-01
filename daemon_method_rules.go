//go:build !js && (!ios || macos) && !android && (!sdk_mobile_bind || ((macos || (darwin && !ios)) && !ios_extension))

// What each daemon method gives, and what stands between it and an agent's shell (§5.8, §16.6; I-7, I-9; owner decision
// 47): one row a method, which the dispatch reads before the handler runs and TestDaemonMethodsHaveTheirRules (cli)
// holds to the methods ur daemon registers, so a new method without a row fails there. The rows that say how the
// dispatch treats a call a harness run's process made:
//
//	methodGuarded       the call's context carries the guard (evs_content_guard.go), which each path and version of a
//	                    repo is asked of, by the table the agent's own evs tools ask
//	methodPersonOnly    refused: what it gives or does is the person's alone
//	methodTaintsFirst   the caller's runs are tainted before the handler runs
//	methodPrivateFirst  and marked private, as a read of the member's vault marks them
//	no row              refused, so a method added without one gives an agent nothing until somebody judged it
//	methodConfirm       refused as the person's alone, by the method's own Confirm and not by its row. The confirmation is
//	                    how a person's call is told from an agent's, and any program of the person can send one; an agent
//	                    has none to give. A method whose confirmed call an agent may make stands in daemonAgentConfirms
//	                    with the reason
//
// And where a method takes a confirmation without needing one, an agent's counts for nothing: the handler sees an
// unconfirmed call, which it answers, holds for an approval or refuses as it does any other.
//
// The others say what a reader of the table wants to know and what the handler does itself: methodAsksAncestry, it asks
// whether a harness is among the caller's ancestors and refuses or narrows its answer; methodTaints, it taints the
// caller's runs. A call no harness run's process made, a person's or an app's, is dispatched as before the table: these
// rows stop misuse by an agent, and not another program of the same person, which methodUnlock alone holds off.
//
// Every build that ships and has a daemon links the guard. The tags that leave daemon_content_guard.go out beside a
// daemon's own are ios_extension and sidecar_http, and the builds that carry them have no daemon either: the extension's
// has sdk_mobile_bind too, and the Worker's is js. A daemon built with one of the two alone could tell nobody from an
// agent, so each caller counts as one there (daemonNoGuard).
//
// Why each method without a confirmation needs none stands in daemon_method_confirms.go.
//
// The rows are what the handlers were read to do on 2026-12-23, and on 2026-12-27 for the methods that came with the
// merge of both lines. The table never changes; safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
)

// What a daemon method gives and how the dispatch treats an agent's call of it.
type DaemonMethodRule uint16

const (
	// Gives no content of a repo, of mail, of a run or of the web, and no secret: names, states and settings at most.
	methodPlain DaemonMethodRule = 0
	// Gives such content.
	methodContent DaemonMethodRule = 1 << (iota - 1)
	// Gives a secret: a password, a one-time code, a token, an invite's code or a signature that signs in.
	methodSecret
	// The dispatch's: see the file header.
	methodGuarded
	methodPersonOnly
	methodTaintsFirst
	methodPrivateFirst
	// The handler's own: see the file header.
	methodAsksAncestry
	methodTaints
	// Its DaemonMethod is a Confirm method: see the file header.
	methodConfirm
	// The person unlocks for each secret it gives.
	methodUnlock
)

// What the dispatch itself does with a row.
const methodDispatched = methodGuarded | methodPersonOnly | methodTaintsFirst | methodPrivateFirst

// Whether the row says that its DaemonMethod is a Confirm method.
func (self DaemonMethodRule) Confirms() bool {
	return self&methodConfirm != 0
}

// Whether an agent's shell gets no answer from method: only the person may call it, or it needs the person's own yes.
func DaemonMethodRefusesAgents(method string) bool {
	rule, ruled := DaemonMethodRuleOf(method)
	return ruled && (rule&methodPersonOnly != 0 || rule.Confirms() && daemonAgentConfirms[method] == "")
}

// Whether the row says that the method gives content or a secret, and whether anything but a confirmation, which any
// program of the person can send, stands between an agent and it.
func (self DaemonMethodRule) Gives() (gives bool, held bool) {
	return self&(methodContent|methodSecret) != 0,
		self&(methodDispatched|methodAsksAncestry|methodTaints|methodUnlock) != 0
}

// A method's row, and false for a method without one.
func DaemonMethodRuleOf(name string) (DaemonMethodRule, bool) {
	rule, ok := daemonMethodRules[name]
	return rule, ok
}

// The methods with a row.
func DaemonMethodRuleNames() []string {
	names := make([]string, 0, len(daemonMethodRules))
	for name := range daemonMethodRules {
		names = append(names, name)
	}
	return names
}

// The guard the dispatch puts over a call: the content's (evs_content_guard.go) and what a row asks.
type daemonCallGuard interface {
	evsContentGuard
	// Whether the caller is a harness run's process, or cannot be told from one.
	harness(ctx context.Context) bool
	// Marks the caller's runs private, durably; again is nothing.
	markPrivate(ctx context.Context) error
}

// Makes a call's guard, which daemon_content_guard.go registers from its init; nil on a build that leaves the file out.
// Written only by init, and read by daemonCallGuardOf alone.
var daemonContentGuardOf func(daemon *Daemon, hello *DaemonHello) daemonCallGuard

// The guard of a call or a git session, daemonNoGuard where the build links none.
func daemonCallGuardOf(daemon *Daemon, hello *DaemonHello) daemonCallGuard {
	if daemonContentGuardOf == nil {
		return daemonNoGuard{}
	}
	return daemonContentGuardOf(daemon, hello)
}

// The guard of a build that links none: every caller counts as an agent's, and nothing can be opened or tainted for it.
type daemonNoGuard struct{}

// No content is admitted without a guard.
func (self daemonNoGuard) admitContent(ctx context.Context, repo *EvsRepo, use evsContentUse, path string) error {
	return ErrDaemonMethodUnruled
}

// Nothing can be tainted without a guard.
func (self daemonNoGuard) taintContent(ctx context.Context) error {
	return ErrDaemonMethodUnruled
}

// Nothing is tainted without a guard.
func (self daemonNoGuard) contentTainted() bool {
	return false
}

// Nothing can be marked without a guard.
func (self daemonNoGuard) limitContent(ctx context.Context) error {
	return ErrDaemonMethodUnruled
}

// Nothing is marked without a guard.
func (self daemonNoGuard) contentLimited() bool {
	return false
}

// Taken as tainted and of limited use.
func (self daemonNoGuard) runsProvenance(ctx context.Context) (tainted bool, limitedUse bool) {
	return true, true
}

// Every caller counts as a harness.
func (self daemonNoGuard) harness(ctx context.Context) bool {
	return true
}

// Nothing can be marked private without a guard.
func (self daemonNoGuard) markPrivate(ctx context.Context) error {
	return ErrDaemonMethodUnruled
}

// The Confirm methods whose confirmed call an agent's shell may make, by name, each with why (see the file header).
var daemonAgentConfirms = map[string]string{
	"enroll": "a cloud environment signs its empty, ephemeral machine in from the session's start, below the harness; the method refuses an agent every other sign-in (daemon_first_sign_in.go; owner decision 1173)",
}

// What a refusal adds for an agent that has a way of its own to what it asked for.
var daemonMethodOwnWays = map[string]string{
	"mail.find": daemonMailOwnWay,
	"mail.list": daemonMailOwnWay,
	"mail.read": daemonMailOwnWay,
	"mail.send": daemonMailOwnWay,

	"bridge.expose":  "an agent's own tool bridge_expose asks the person for the same",
	"bridge.forward": "an agent's own tool bridge_forward asks the person for the same",
	"id.create":      "an agent's own tool mail_alias_create asks the person for the same",
	"socket.listen":  "an agent's own tool socket_listen asks the person for the same",
	"tls.publish":    "an agent's own tool tls_publish asks the person for the same",
}

const daemonMailOwnWay = "an agent reads and sends mail with its own mail tools"

// The context method's handler runs call in, or why the caller may not call it: see the file header.
func (self *Daemon) ruledContext(ctx context.Context, method *DaemonMethod, call *DaemonCall) (context.Context, error) {
	if SidecarProgramCalls(ctx) {
		// a Go app acts as itself, by its own calls alone (go_app_call.go)
		return nil, ErrDaemonMethodPersonOnly
	}
	rule, ruled := DaemonMethodRuleOf(method.Name)
	if method.Confirm && daemonAgentConfirms[method.Name] == "" {
		rule |= methodPersonOnly
	}
	// a confirmation the method doesn't need, which is worth asking who sent it
	offered := call.Confirmed && !method.Confirm
	if ruled && rule&methodDispatched == 0 && !offered {
		return ctx, nil
	}
	guard := daemonCallGuardOf(self, call.Hello)
	ruledCtx, err := ruledCallContext(ctx, rule, ruled, guard)
	if errors.Is(err, ErrDaemonMethodPersonOnly) && daemonMethodOwnWays[method.Name] != "" {
		return nil, fmt.Errorf("%w; %s", err, daemonMethodOwnWays[method.Name])
	}
	if err == nil && offered && guard.harness(ctx) {
		call.Confirmed = false
	}
	return ruledCtx, err
}

// ruledContext under guard.
func ruledCallContext(ctx context.Context, rule DaemonMethodRule, ruled bool, guard daemonCallGuard) (context.Context, error) {
	if rule&^methodGuarded&methodDispatched != 0 || !ruled {
		if !guard.harness(ctx) {
			return ctx, nil
		}
		switch {
		case !ruled:
			return nil, ErrDaemonMethodUnruled
		case rule&methodPersonOnly != 0:
			return nil, ErrDaemonMethodPersonOnly
		}
		if rule&methodPrivateFirst != 0 {
			if err := guard.markPrivate(ctx); err != nil {
				return nil, err
			}
		}
		if rule&methodTaintsFirst != 0 {
			if err := guard.taintContent(ctx); err != nil {
				return nil, err
			}
		}
	}
	if rule&methodGuarded != 0 {
		ctx = withEvsContentGuard(ctx, guard)
	}
	return ctx, nil
}

// Whether a harness run's process made the call, or one that cannot be told from it.
func (self *DaemonCall) UnderHarness(ctx context.Context) bool {
	return self.daemon != nil && daemonCallGuardOf(self.daemon, self.Hello).harness(ctx)
}

// Who asks for the statements the call of the method named name files (evs_statement_poster.go), once ruledContext has
// judged the caller: a person for their confirmed call, never for one of the confirmed calls an agent may make as well
// (daemonAgentConfirms) that comes from under a harness.
func (self *DaemonCall) statementOrigin(ctx context.Context, name string) SidecarActOrigin {
	origin := daemonConnectionOrigin(self)
	if origin == SidecarActConfirmed && daemonAgentConfirms[name] != "" && self.UnderHarness(ctx) {
		return SidecarActUnconfirmed
	}
	return origin
}

// Asks the guard for the whole of repo on behalf of a method that judges each push itself (git.run). Nil for a call no
// harness run's process made.
func (self *DaemonCall) admitRepo(ctx context.Context, repo *EvsRepo) error {
	if self.daemon == nil {
		return nil
	}
	return daemonCallGuardOf(self.daemon, self.Hello).admitContent(ctx, repo, evsContentWhole, "")
}

// The rows, by method.
var daemonMethodRules = map[string]DaemonMethodRule{
	"acl.log":                      methodPlain,
	"acl.push":                     methodConfirm,
	"acl.push.plan":                methodContent | methodPersonOnly,
	"acl.show":                     methodContent | methodPersonOnly,
	"acl.source":                   methodContent | methodPersonOnly,
	"acl.test":                     methodPlain,
	"admin.agents.act":             methodConfirm,
	"admin.agents.plan":            methodPlain,
	"admin.auth_keys.name":         methodConfirm,
	"admin.auth_keys.names":        methodPlain,
	"admin.delegations.list":       methodPlain,
	"admin.delegations.revoke":     methodConfirm,
	"admin.directory":              methodAsksAncestry | methodConfirm,
	"admin.directory.new":          methodConfirm,
	"admin.directory.show":         methodPlain,
	"admin.mail.disable_plan":      methodAsksAncestry,
	"admin.members.act":            methodConfirm,
	"admin.members.hold":           methodConfirm,
	"admin.members.owed":           methodPlain,
	"admin.members.plan":           methodPlain,
	"admin.members.statement":      methodConfirm,
	"admin.network":                methodPlain,
	"admin.record.new":             methodConfirm,
	"admin.scopes.add":             methodAsksAncestry | methodConfirm,
	"admin.scopes.show":            methodPlain,
	"admin.settings":               methodAsksAncestry | methodConfirm,
	"admin.settings.feature":       methodAsksAncestry | methodConfirm,
	"admin.settings.show":          methodPlain,
	"admin.settings.tags":          methodPersonOnly, // the tags whose devices one admin alone could admit, for the person to review
	"admin.settings.tags.activate": methodAsksAncestry | methodConfirm,
	"admin.versioning.get":         methodPlain,
	"admin.versioning.save":        methodConfirm,
	"agents.graph":                 methodContent | methodTaints,
	"agents.inbox":                 methodContent | methodTaints,
	"agents.list":                  methodContent | methodTaints,
	"agents.revoke":                methodConfirm,
	"agents.send":                  methodAsksAncestry | methodTaints,
	"agents.watch":                 methodContent | methodTaints,
	"agents.working":               methodPlain,
	"approvals.app.request":        methodConfirm,
	"approvals.app.requests":       methodContent | methodTaints,
	"approvals.browser_confirm":    methodConfirm,
	"approvals.browser_preview":    methodPlain,
	"approvals.cancel":             methodConfirm,
	"approvals.check":              methodPlain,
	"approvals.check_cancel":       methodPersonOnly, // whether the check is there is the person's choice, as the mode it serves
	"approvals.check_get":          methodPersonOnly,
	"approvals.cleanup_list":       methodPlain,
	"approvals.cleanup_revoke":     methodConfirm,
	"approvals.decide":             methodConfirm,
	"approvals.decide.begin":       methodConfirm,
	"approvals.decide.finish":      methodConfirm,
	"approvals.file":               methodContent | methodPersonOnly | methodAsksAncestry,
	"approvals.history":            methodPlain,
	"approvals.list":               methodPlain,
	"approvals.mark":               methodAsksAncestry | methodConfirm,
	"approvals.mode":               methodAsksAncestry | methodConfirm,
	"approvals.open":               methodConfirm,
	"approvals.request":            methodConfirm,
	"approvals.requests":           methodContent | methodTaintsFirst,
	"approvals.revoke_plan":        methodPlain,
	"approvals.settings":           methodPlain,
	"approvals.standing":           methodContent | methodPersonOnly | methodAsksAncestry,
	"approvals.take_back":          methodPersonOnly | methodAsksAncestry | methodConfirm,
	"approvals.unlock":             methodAsksAncestry | methodUnlock | methodConfirm,
	"approvals.unlock.policy":      methodPlain,
	"approvals.unlock.set":         methodAsksAncestry | methodConfirm,
	"assistants.connect":           methodPersonOnly | methodAsksAncestry | methodConfirm,
	"assistants.status":            methodPersonOnly | methodAsksAncestry,
	"assistants.turn_off":          methodPersonOnly | methodAsksAncestry | methodConfirm,
	"assistants.turn_on":           methodPersonOnly | methodAsksAncestry | methodConfirm,
	"areas":                        methodPlain,
	"bash.missing.note":            methodPlain, // counts names, and only where the person turned that on
	"bash.missing.set":             methodPersonOnly,
	"bash.missing.show":            methodPlain,
	"bridge.accept_invite":         methodPersonOnly | methodConfirm,
	"bridge.activate":              methodPersonOnly | methodConfirm,
	"bridge.block":                 methodConfirm,
	"bridge.close":                 methodPlain,
	"bridge.devices":               methodPlain,
	"bridge.discovery":             methodConfirm,
	"bridge.discovery.unhide":      methodAsksAncestry | methodConfirm,
	"bridge.egress":                methodConfirm,
	"bridge.expose":                methodPersonOnly,
	"bridge.forward":               methodPersonOnly,
	"bridge.forwarding.changes":    methodPlain,
	"bridge.forwarding.community":  methodPersonOnly, // a paired app's own, as its setup is: another caller's hand would end the app's
	// a paired app's own forwarding token, which its handler gives any control session of a paired network
	"bridge.forwarding.setup":   methodSecret | methodPersonOnly,
	"bridge.forwarding.witness": methodPlain,
	// the statement that lets an auth key's devices in: public keys and ids, no secret (daemon_auth_key_approvals.go)
	"admin.auth_keys.pre_approve":        methodConfirm,
	"admin.auth_keys.pre_approve.begin":  methodConfirm,
	"admin.auth_keys.pre_approve.check":  methodPlain,
	"admin.auth_keys.pre_approve.finish": methodConfirm,
	// an invite's code, once: the person asked for it at /dev/tty and hands it on
	"bridge.invite":                     methodSecret | methodPersonOnly | methodConfirm,
	"bridge.look_invite":                methodPersonOnly | methodConfirm,
	"bridge.share":                      methodAsksAncestry | methodConfirm,
	"bridge.shares":                     methodPersonOnly,
	"bridge.use_share":                  methodPersonOnly | methodConfirm,
	"bridge.end_share":                  methodPersonOnly | methodConfirm,
	"bridge.status":                     methodPlain,
	"burner.burn":                       methodConfirm,
	"burner.create":                     methodPersonOnly,
	"burner.ls":                         methodPlain,
	"burner.pause":                      methodConfirm,
	"burner.rotate":                     methodConfirm,
	"calendar.link.check":               methodAsksAncestry | methodPersonOnly,
	"calendar.link.default":             methodAsksAncestry | methodConfirm,
	"calendar.link.ls":                  methodPlain,
	"calendar.link.member":              methodPlain,
	"calendar.link.replace":             methodPlain,
	"calendar.link.rm":                  methodAsksAncestry | methodConfirm,
	"calendar.link.set":                 methodAsksAncestry | methodConfirm,
	"calendar.list":                     methodContent | methodTaints,
	"calendar.proposed":                 methodContent | methodTaints,
	"calendar.proposed.answer":          methodAsksAncestry | methodConfirm,
	"calendar.proposed.answers":         methodPlain,
	"calendar.reconcile":                methodAsksAncestry | methodConfirm,
	"cloud.clouds":                      methodPlain,
	"cloud.create":                      methodConfirm,
	"cloud.delete":                      methodConfirm,
	"cloud.enclave_offers":              methodAsksAncestry | methodConfirm,
	"cloud.facts":                       methodPersonOnly,
	"cloud.forget":                      methodConfirm,
	"cloud.plan":                        methodPlain,
	"cloud.projects":                    methodPlain,
	"cloud.regions":                     methodAsksAncestry | methodConfirm,
	"cloud.resize":                      methodConfirm,
	"cloud.restart":                     methodConfirm,
	"cloud.share":                       methodConfirm,
	"cloud.sign_in":                     methodAsksAncestry | methodConfirm,
	"cloud.sign_in_begin":               methodAsksAncestry,
	"cloud.sign_in_end":                 methodAsksAncestry,
	"cloud.stacks":                      methodPlain,
	"cloud.start":                       methodConfirm,
	"cloud.status":                      methodPlain,
	"cloud.stop":                        methodConfirm,
	"cloud.update":                      methodConfirm,
	"compute.balance":                   methodAsksAncestry,
	"compute.budget.raise":              methodPersonOnly,
	"compute.budgets":                   methodPersonOnly,
	"compute.charges":                   methodPlain,
	"compute.checkout":                  methodPlain,
	"compute.disclosure.ack":            methodAsksAncestry | methodConfirm,
	"compute.disclosure.ack_network":    methodAsksAncestry | methodConfirm,
	"compute.disclosure.ack_shown":      methodAsksAncestry | methodConfirm,
	"compute.disclosure.list":           methodPlain,
	"compute.disclosure.open":           methodAsksAncestry | methodConfirm,
	"compute.disclosure.open_shown":     methodAsksAncestry | methodConfirm,
	"compute.disclosure.policy_version": methodPlain,
	"compute.disclosure.remove_network": methodAsksAncestry | methodConfirm,
	"compute.invoice":                   methodPlain,
	"compute.low":                       methodPlain,
	"compute.mismatches":                methodPlain,
	"compute.needed":                    methodPlain,
	"compute.not_now":                   methodPlain,
	"compute.overruns":                  methodAsksAncestry,
	"compute.overruns.answer":           methodAsksAncestry | methodConfirm,
	"compute.paygo":                     methodPlain,
	"compute.redeem":                    methodAsksAncestry | methodConfirm,
	"compute.refund":                    methodConfirm,
	"compute.request":                   methodConfirm,
	"compute.reserve":                   methodConfirm,
	"compute.spend":                     methodAsksAncestry,
	"compute.statement":                 methodPlain,
	"compute.terms":                     methodPlain,
	"compute.terms.accept":              methodAsksAncestry | methodConfirm,
	"compute.tiers":                     methodPlain,
	"connections.answer":                methodAsksAncestry | methodConfirm,
	"connections.connect":               methodAsksAncestry | methodConfirm,
	"connections.connect.check":         methodAsksAncestry,
	"connections.disconnect":            methodAsksAncestry | methodConfirm,
	"connections.disconnect.plan":       methodPlain,
	"connections.egress":                methodAsksAncestry | methodConfirm,
	"connections.leave":                 methodAsksAncestry | methodConfirm,
	"connections.leave.plan":            methodPlain,
	"connections.ls":                    methodPlain,
	"connections.replace.dismiss":       methodAsksAncestry | methodConfirm,
	"connections.replace.ls":            methodPlain,
	"connections.services":              methodPlain,
	"connections.services.shown":        methodPlain,
	"connections.show":                  methodPlain,
	"connections.statuses":              methodPlain,
	"daemon.background":                 methodPlain,
	"daemon.background.set":             methodConfirm,
	"daemon.end":                        methodPersonOnly, // an end for good asks the person's yes in its handler, a hand over to the installed daemon none
	"daemon.left":                       methodPlain,
	"daemon.left.erase":                 methodPersonOnly | methodConfirm,
	"devices.cosign":                    methodConfirm,
	"devices.cosign.begin":              methodConfirm,
	"devices.cosign.finish":             methodConfirm,
	"devices.keep":                      methodPersonOnly, // what it shows is what a removal keeps
	"devices.list":                      methodPlain,
	"devices.name":                      methodConfirm,
	"devices.preview":                   methodPlain,
	"devices.proposal":                  methodPlain,
	"devices.refuse":                    methodConfirm,
	"devices.revoke":                    methodConfirm,
	"devices.revoke.begin":              methodConfirm,
	"devices.revoke.finish":             methodConfirm,
	"devices.waiting":                   methodPlain,
	"directory.access":                  methodPersonOnly, // whom a project's admins gave access
	"directory.access.end":              methodConfirm,
	"directory.announce":                methodConfirm,
	"directory.approve":                 methodConfirm,
	"directory.cancel":                  methodPersonOnly, // a person's own request is theirs to take back
	"directory.claims":                  methodPlain,
	"directory.claims.confirm":          methodConfirm,
	"directory.deny":                    methodConfirm,
	"directory.erase":                   methodConfirm,
	"directory.list":                    methodContent | methodTaints,
	"directory.projects":                methodContent | methodTaints,
	"directory.request":                 methodAsksAncestry | methodConfirm,
	"directory.requests":                methodContent | methodTaints,
	"directory.revoke":                  methodConfirm,
	"directory.runs.keep":               methodPlain,
	"directory.runs.show":               methodPlain,
	"directory.withdraw":                methodPlain,
	"directory.worker":                  methodPlain,
	"enclave.again":                     methodAsksAncestry | methodConfirm,
	"enclave.again_cancel":              methodAsksAncestry | methodConfirm,
	"enclave.again_offer":               methodContent | methodAsksAncestry | methodPersonOnly,
	"enclave.again_wait":                methodAsksAncestry | methodPersonOnly,
	"enclave.change":                    methodAsksAncestry | methodConfirm,
	"enclave.change_plan":               methodAsksAncestry | methodPersonOnly,
	"enclave.egress":                    methodAsksAncestry | methodConfirm,
	"enclave.egress_plan":               methodAsksAncestry | methodPersonOnly,
	"enclave.egress_status":             methodAsksAncestry | methodPersonOnly,
	"enclave.held":                      methodAsksAncestry | methodPersonOnly,
	"enclave.indexer_shape":             methodPlain,
	"enclave.keeper":                    methodAsksAncestry | methodConfirm,
	"enclave.keeper_plan":               methodAsksAncestry | methodPersonOnly,
	"enclave.kept":                      methodPlain,
	"enclave.kept_by_indexer":           methodPlain,
	"enclave.kept_end":                  methodAsksAncestry | methodConfirm,
	"enclave.launch":                    methodAsksAncestry | methodConfirm,
	"enclave.launch_plan":               methodAsksAncestry | methodPersonOnly,
	"enclave.list":                      methodPlain,
	"enclave.machines":                  methodPlain,
	"enclave.provider":                  methodAsksAncestry,
	"enclave.release":                   methodAsksAncestry | methodConfirm,
	"enclave.resolve":                   methodPlain,
	"enroll":                            methodAsksAncestry | methodConfirm,
	"events":                            methodPlain,
	"evs.delete":                        methodGuarded | methodConfirm,
	"evs.erase":                         methodAsksAncestry | methodConfirm,
	"evs.erase.preview":                 methodContent | methodPersonOnly | methodAsksAncestry,
	"evs.erasures":                      methodContent | methodPersonOnly, // erased files' paths, which the handler asks no guard of
	"evs.export":                        methodContent | methodGuarded,
	"evs.git.credential":                methodSecret | methodGuarded,
	"evs.holds":                         methodPlain,
	"evs.folders":                       methodPersonOnly, // who may change files where, by name, and who did against it
	"evs.folders.change":                methodConfirm,
	"evs.folders.names":                 methodPersonOnly,
	"evs.folders.put_back":              methodConfirm,
	"evs.folders.reset":                 methodConfirm,
	"evs.import":                        methodContent | methodGuarded,
	"evs.index.rebuild":                 methodConfirm,
	"evs.index.settings":                methodConfirm,
	"evs.index.status":                  methodPlain,
	"evs.jj.identity":                   methodPlain,
	"evs.lfs.download":                  methodContent | methodGuarded,
	"evs.lfs.upload":                    methodContent | methodGuarded,
	"evs.lfs.window":                    methodContent | methodGuarded,
	"evs.lock":                          methodConfirm,
	"evs.log":                           methodContent | methodGuarded,
	"evs.ls":                            methodContent | methodGuarded,
	"evs.mount.add":                     methodContent | methodGuarded,
	"evs.mount.create":                  methodConfirm,
	"evs.mount.find":                    methodPlain,
	"evs.mount.listen":                  methodPlain,                      // the addresses of git's own listeners, no repo
	"evs.mount.listen.set":              methodPersonOnly | methodConfirm, // which computers reach the person's repos
	"evs.mount.share":                   methodConfirm,
	"evs.name":                          methodConfirm,
	"evs.names":                         methodPlain,
	"evs.places":                        methodPlain, // which repository a name means, as evs.names answers for all
	"evs.rekey.start":                   methodConfirm,
	"evs.rekey.status":                  methodPlain,
	"evs.repair":                        methodPlain,
	"evs.reseed":                        methodConfirm,
	"evs.restore":                       methodGuarded | methodConfirm,
	"evs.retry":                         methodPlain,
	"evs.rules.file":                    methodConfirm,
	"evs.rules.reset":                   methodConfirm,
	"evs.rules.show":                    methodPlain,
	"evs.rules.subjects":                methodPlain,
	"evs.status":                        methodPlain,
	"evs.versioning":                    methodPlain,
	"fetch":                             methodContent | methodTaints,
	"files.card":                        methodContent | methodAsksAncestry | methodConfirm,
	"files.copy":                        methodContent | methodAsksAncestry | methodConfirm,
	"files.discard":                     methodContent | methodAsksAncestry | methodConfirm,
	"files.disclose":                    methodContent | methodAsksAncestry | methodConfirm,
	"files.draft":                       methodContent | methodAsksAncestry | methodConfirm,
	"files.export":                      methodContent | methodAsksAncestry | methodConfirm,
	"files.external":                    methodContent | methodAsksAncestry | methodConfirm,
	"files.find":                        methodContent | methodTaints,
	"files.leave":                       methodContent | methodAsksAncestry | methodConfirm,
	"files.mentions":                    methodContent | methodAsksAncestry | methodConfirm,
	"files.open":                        methodContent | methodAsksAncestry | methodConfirm,
	"files.rg":                          methodContent | methodTaints,
	"files.script.copy":                 methodContent | methodGuarded,
	"files.script.list":                 methodContent | methodGuarded,
	"files.script.read":                 methodContent | methodGuarded,
	"files.script.repos":                methodPlain, // names, and a locked repo's too
	"files.script.save":                 methodGuarded,
	"files.script.stat":                 methodContent | methodGuarded,
	"files.rg_sparse":                   methodContent | methodAsksAncestry | methodTaints, // git.run's checks, by gitDaemonConnection
	"files.save":                        methodContent | methodAsksAncestry | methodConfirm,
	"files.status":                      methodContent | methodAsksAncestry | methodConfirm,
	"files.written":                     methodContent | methodAsksAncestry | methodConfirm,
	"gateway.fronts":                    methodPlain,
	"gateway.grants":                    methodPlain,
	// a minute's key by which the commands below prove the port is the daemon's before they ask for a token. An agent's
	// own run needs it as they do, and it opens nothing but that proof
	"gateway.key": methodSecret,
	// a token for a harness that ur gateway run starts, bound to that child and to the runs above it: an agent that
	// starts another harness is meant to have it
	"gateway.run_token": methodSecret,
	"gateway.status":    methodPlain,
	// the harness's own token for its model calls, which its credential command asks for from under it: an agent's shell
	// gets one bound to its own run, and no other (GatewayServer.mintToken)
	"gateway.token":                           methodSecret | methodAsksAncestry,
	"git.front":                               methodPersonOnly,
	"git.run":                                 methodContent | methodAsksAncestry | methodTaints,
	"git.status":                              methodPlain,
	"git_hosts.host.check":                    methodPersonOnly | methodAsksAncestry,
	"git_hosts.host.confirm":                  methodAsksAncestry | methodConfirm,
	"git_hosts.host.rm":                       methodAsksAncestry | methodConfirm,
	"git_hosts.key.rm":                        methodAsksAncestry | methodConfirm,
	"git_hosts.key.save":                      methodAsksAncestry | methodConfirm,
	"git_hosts.name.set":                      methodAsksAncestry | methodConfirm,
	"git_hosts.repository.allow":              methodAsksAncestry | methodConfirm,
	"git_hosts.repository.rm":                 methodAsksAncestry | methodConfirm,
	"git_hosts.show":                          methodPlain,
	"git_repositories.create":                 methodAsksAncestry | methodConfirm,
	"git_repositories.list":                   methodPlain,
	"goapps.answer":                           methodConfirm,
	"goapps.budget":                           methodConfirm,
	"goapps.build":                            methodAsksAncestry | methodTaints,
	"goapps.build.cancel":                     methodAsksAncestry,
	"goapps.build.show":                       methodContent | methodAsksAncestry | methodTaints,
	"goapps.keep":                             methodPersonOnly,
	"goapps.kept":                             methodPersonOnly,
	"goapps.kept.remove":                      methodPersonOnly,
	"goapps.list":                             methodContent | methodTaintsFirst | methodPrivateFirst,
	"goapps.log":                              methodContent | methodTaintsFirst | methodPrivateFirst,
	"goapps.module":                           methodContent | methodTaints,
	"goapps.new":                              methodConfirm,
	"goapps.page":                             methodContent | methodTaintsFirst | methodPrivateFirst,
	"goapps.places":                           methodPersonOnly,
	"goapps.prepare":                          methodPersonOnly,
	"goapps.resolve":                          methodPlain,
	"goapps.review":                           methodContent | methodPersonOnly,
	"goapps.run":                              methodAsksAncestry,
	"goapps.run_on":                           methodConfirm,
	"goapps.stop":                             methodAsksAncestry,
	"goapps.watch":                            methodPlain,
	"goapps.withdraw":                         methodPersonOnly,
	"harness.agent":                           methodAsksAncestry,
	"harness.agents":                          methodContent | methodAsksAncestry,
	"harness.close":                           methodContent | methodAsksAncestry | methodConfirm,
	"harness.command":                         methodContent | methodAsksAncestry | methodTaints,
	"harness.compact":                         methodContent | methodAsksAncestry | methodConfirm,
	"harness.console_session":                 methodContent | methodAsksAncestry | methodConfirm,
	"harness.continue":                        methodAsksAncestry | methodConfirm,
	"harness.continue_plan":                   methodPlain,
	"harness.deadline":                        methodContent | methodAsksAncestry | methodConfirm,
	"harness.device_read":                     methodContent | methodAsksAncestry,
	"harness.events":                          methodContent | methodTaintsFirst | methodPrivateFirst | methodAsksAncestry,
	"harness.export":                          methodContent | methodTaints | methodConfirm,
	"harness.instructions.set":                methodContent | methodAsksAncestry | methodConfirm,
	"harness.instructions.show":               methodContent | methodAsksAncestry,
	"harness.job_stop":                        methodAsksAncestry | methodConfirm,
	"harness.jobs":                            methodContent | methodAsksAncestry | methodConfirm,
	"harness.list":                            methodContent | methodAsksAncestry,
	"harness.memory":                          methodContent | methodAsksAncestry | methodConfirm,
	"harness.mentor":                          methodContent | methodAsksAncestry | methodConfirm,
	"harness.model_switch":                    methodAsksAncestry,
	"harness.prompt":                          methodAsksAncestry,
	"harness.remote":                          methodContent | methodAsksAncestry | methodConfirm,
	"harness.respond_question":                methodContent | methodAsksAncestry | methodConfirm,
	"harness.respond_ui":                      methodContent | methodAsksAncestry | methodConfirm,
	"harness.reviewer":                        methodContent | methodAsksAncestry | methodConfirm,
	"harness.runs":                            methodAsksAncestry,
	"harness.runs_auto_expire":                methodAsksAncestry | methodConfirm,
	"harness.runs_expire":                     methodAsksAncestry | methodConfirm,
	"harness.runs_prune":                      methodAsksAncestry | methodConfirm,
	"harness.runs_prune_plan":                 methodPersonOnly | methodAsksAncestry,
	"harness.runs_search":                     methodContent | methodAsksAncestry | methodConfirm,
	"harness.runs_search_member":              methodContent | methodAsksAncestry | methodConfirm,
	"harness.session_page":                    methodContent | methodAsksAncestry | methodConfirm,
	"harness.session_part":                    methodContent | methodAsksAncestry | methodConfirm,
	"harness.show":                            methodContent | methodTaints,
	"harness.stop_asking_away":                methodAsksAncestry | methodConfirm,
	"harness.take_back":                       methodContent | methodAsksAncestry | methodConfirm,
	"harness.work.earlier":                    methodContent | methodAsksAncestry,
	"harness.work.items":                      methodContent | methodAsksAncestry,
	"harness.work.state":                      methodContent | methodAsksAncestry,
	"history.cancel":                          methodPersonOnly | methodConfirm,
	"history.drop":                            methodPersonOnly | methodConfirm,
	"history.drops":                           methodContent | methodGuarded,
	"history.preview":                         methodContent | methodGuarded,
	"hook.event":                              methodTaints,
	"human.bash":                              methodContent | methodTaintsFirst,
	"human.decline":                           methodPersonOnly | methodAsksAncestry | methodConfirm,
	"human.pending":                           methodContent | methodPersonOnly | methodAsksAncestry,
	"human.submit":                            methodPersonOnly | methodAsksAncestry | methodConfirm,
	"id.admin":                                methodPlain,
	"id.admin_create":                         methodConfirm,
	"id.create":                               methodPersonOnly,
	"id.group_add":                            methodConfirm,
	"id.group_create":                         methodConfirm,
	"id.group_rm":                             methodConfirm,
	"id.groups":                               methodPlain,
	"id.ls":                                   methodPlain,
	"id.rm":                                   methodConfirm,
	"identity.start_over":                     methodAsksAncestry | methodConfirm,
	"import.changes":                          methodContent | methodAsksAncestry,
	"import.control":                          methodContent | methodAsksAncestry,
	"import.detect":                           methodContent | methodAsksAncestry,
	"import.featured":                         methodContent | methodAsksAncestry,
	"import.get":                              methodContent | methodAsksAncestry,
	"import.keep":                             methodContent | methodAsksAncestry,
	"import.list":                             methodContent | methodAsksAncestry,
	"import.removal":                          methodContent | methodAsksAncestry,
	"import.remove":                           methodContent | methodAsksAncestry,
	"import.update":                           methodContent | methodAsksAncestry,
	"import.warning":                          methodContent | methodAsksAncestry,
	"indexer.designate":                       methodConfirm,
	"indexer.designations":                    methodPlain,
	"indexer.list":                            methodPlain,
	"indexer.retire":                          methodConfirm,
	"indexer.retire_scope":                    methodConfirm,
	"infer.run":                               methodContent | methodAsksAncestry,
	"kept.count":                              methodPersonOnly | methodAsksAncestry,
	"kept.delete":                             methodAsksAncestry | methodConfirm,
	"kept.list":                               methodContent | methodPersonOnly | methodAsksAncestry,
	"kept.push":                               methodContent | methodPersonOnly | methodAsksAncestry,
	"kept.send":                               methodContent | methodAsksAncestry | methodConfirm,
	"keychain.pass":                           methodConfirm,
	"keychain.recover":                        methodConfirm,
	"keychain.recovery_anchor":                methodPlain,
	"keychain.recovery_bind":                  methodConfirm,
	"keychain.recovery_bind.begin":            methodConfirm,
	"keychain.recovery_bind.finish":           methodConfirm,
	"keychain.rotate":                         methodConfirm,
	"keychain.start_over":                     methodConfirm,
	"keychain.start_over.admission":           methodPlain,
	"keychain.start_over.take_back":           methodConfirm,
	"keys.add_presence":                       methodConfirm,
	"keys.add_ssh":                            methodConfirm,
	"keys.list":                               methodPlain,
	"keys.presence.begin":                     methodConfirm,
	"keys.presence.finish":                    methodConfirm,
	"keys.presence.prove":                     methodConfirm,
	"keys.remove":                             methodConfirm,
	"keys.rotate":                             methodConfirm,
	"listeners.add_rule":                      methodAsksAncestry | methodConfirm,
	"listeners.ask_access":                    methodAsksAncestry | methodConfirm,
	"listeners.cancel_access":                 methodAsksAncestry | methodConfirm,
	"listeners.confirm":                       methodAsksAncestry | methodConfirm,
	"listeners.hide":                          methodPlain,
	"listeners.hide_device":                   methodAsksAncestry,
	"listeners.label":                         methodAsksAncestry | methodConfirm,
	"listeners.list":                          methodPlain,
	"listeners.map":                           methodAsksAncestry | methodConfirm,
	"listeners.plan_access":                   methodContent | methodPersonOnly,
	"listeners.plan_rule":                     methodPlain,
	"listeners.prompt":                        methodPlain,
	"listeners.refresh":                       methodPlain,
	"listeners.status":                        methodPlain,
	"listeners.unhide":                        methodAsksAncestry | methodConfirm,
	"listeners.view":                          methodPlain,
	"listeners.watch":                         methodPlain,
	"lock":                                    methodPlain,
	"login.admission":                         methodPlain,
	"login.app":                               methodPlain,
	"logout":                                  methodPersonOnly | methodConfirm,
	"logout.review":                           methodPersonOnly, // it hands shared inboxes' keys on, and says what a sign-out loses
	"logout.storage":                          methodPlain,
	"mail.attach_file":                        methodPersonOnly | methodAsksAncestry,
	"mail.attachment":                         methodContent | methodAsksAncestry | methodConfirm,
	"mail.block":                              methodAsksAncestry | methodConfirm,
	"mail.cancel_send":                        methodConfirm,
	"mail.browser.address":                    methodSecret | methodPersonOnly | methodAsksAncestry | methodUnlock,
	"mail.browser.fill":                       methodSecret | methodPersonOnly | methodAsksAncestry | methodUnlock,
	"mail.browser.logins":                     methodContent | methodPersonOnly | methodAsksAncestry,
	"mail.browser.pair":                       methodPersonOnly | methodAsksAncestry,
	"mail.browser.passkey.create":             methodSecret | methodPersonOnly | methodAsksAncestry | methodUnlock,
	"mail.browser.passkey.get":                methodSecret | methodPersonOnly | methodAsksAncestry | methodUnlock,
	"mail.browser.state":                      methodPersonOnly | methodAsksAncestry,
	"mail.browser.unpair":                     methodPersonOnly | methodAsksAncestry,
	"mail.browsers":                           methodAsksAncestry | methodConfirm,
	"mail.browsers.allow":                     methodAsksAncestry | methodUnlock | methodConfirm,
	"mail.browsers.refuse":                    methodAsksAncestry | methodConfirm,
	"mail.browsers.remove":                    methodAsksAncestry | methodConfirm,
	"mail.check_send":                         methodPlain,
	"mail.codes":                              methodSecret | methodPersonOnly | methodConfirm,
	"mail.coverage":                           methodPlain,
	"mail.credential":                         methodConfirm,
	"mail.detach_file":                        methodPersonOnly | methodAsksAncestry,
	"mail.disable":                            methodConfirm,
	"mail.drafts":                             methodContent | methodPersonOnly | methodAsksAncestry,
	"mail.drop_draft":                         methodPersonOnly | methodAsksAncestry,
	"mail.enable":                             methodConfirm,
	"mail.find":                               methodContent | methodPersonOnly | methodAsksAncestry | methodTaints,
	"mail.flags":                              methodAsksAncestry | methodConfirm,
	"mail.forward":                            methodContent | methodPersonOnly | methodAsksAncestry | methodConfirm,
	"mail.inbox_settings":                     methodContent | methodPersonOnly | methodConfirm,
	"mail.inbox_settings.set":                 methodContent | methodPersonOnly | methodConfirm,
	"mail.indexer_confirm":                    methodAsksAncestry | methodConfirm,
	"mail.indexer_notice":                     methodPlain,
	"mail.indexer_plan":                       methodAsksAncestry | methodPersonOnly,
	"mail.keep_draft":                         methodPersonOnly | methodAsksAncestry,
	"mail.list":                               methodContent | methodPersonOnly | methodTaints,
	"mail.load_pictures":                      methodContent | methodPersonOnly | methodAsksAncestry,
	"mail.login_end":                          methodContent | methodAsksAncestry | methodUnlock | methodConfirm,
	"mail.login_end.review":                   methodContent | methodAsksAncestry | methodConfirm,
	"mail.login_end.state":                    methodAsksAncestry | methodConfirm,
	"mail.login_put_back":                     methodAsksAncestry | methodConfirm,
	"mail.login_trash":                        methodContent | methodAsksAncestry | methodConfirm,
	"mail.on_approval.address":                methodAsksAncestry | methodConfirm,
	"mail.on_approval.send":                   methodAsksAncestry | methodConfirm,
	"mail.on_approval.wait":                   methodAsksAncestry,
	"mail.on_approval.withdraw":               methodAsksAncestry,
	"mail.other_receivers":                    methodPlain,
	"mail.outside_sender":                     methodPlain,
	"mail.password.generate":                  methodSecret | methodAsksAncestry | methodConfirm,
	"mail.password.rotate":                    methodAsksAncestry | methodConfirm,
	"mail.people":                             methodPlain,
	"mail.place":                              methodPlain,
	"mail.read":                               methodContent | methodPersonOnly | methodTaints,
	"mail.read_file":                          methodContent | methodPersonOnly | methodAsksAncestry,
	"mail.read_picture":                       methodContent | methodPersonOnly | methodAsksAncestry,
	"mail.read_sent":                          methodContent | methodPersonOnly | methodAsksAncestry,
	"mail.recipients.rm":                      methodConfirm,
	"mail.records":                            methodPlain,
	"mail.records.fix":                        methodAsksAncestry | methodConfirm,
	"mail.report_settings":                    methodAsksAncestry | methodConfirm,
	"mail.report_settings.set":                methodAsksAncestry | methodConfirm,
	"mail.report_spam":                        methodAsksAncestry | methodConfirm,
	"mail.rule":                               methodContent | methodPersonOnly | methodAsksAncestry | methodConfirm,
	"mail.secret.reveal":                      methodSecret | methodAsksAncestry | methodUnlock | methodConfirm,
	"mail.agent_send":                         methodAsksAncestry,
	"mail.send":                               methodPersonOnly,
	"mail.send_result":                        methodPlain,
	"mail.spam":                               methodContent | methodPersonOnly | methodAsksAncestry | methodConfirm,
	"mail.sends":                              methodContent | methodPersonOnly,
	"mail.status":                             methodPlain,
	"mail.store.allowed":                      methodAsksAncestry,
	"mail.store.designate.begin":              methodAsksAncestry | methodConfirm,
	"mail.store.designate.finish":             methodAsksAncestry | methodConfirm,
	"mail.store.receiver":                     methodAsksAncestry,
	"mail.tls.allow":                          methodPersonOnly | methodAsksAncestry | methodConfirm,
	"mail.tls.allowed":                        methodContent | methodPersonOnly | methodAsksAncestry | methodConfirm,
	"mail.tls.end":                            methodPersonOnly | methodAsksAncestry | methodConfirm,
	"mail.unchecked":                          methodContent | methodAsksAncestry | methodConfirm,
	"mail.unchecked.answer":                   methodContent | methodAsksAncestry | methodUnlock | methodConfirm,
	"mail.unread":                             methodPlain,
	"mail.unsubscribe":                        methodAsksAncestry | methodConfirm,
	"mail.vault.get":                          methodContent | methodPersonOnly | methodConfirm,
	"mail.vault.ls":                           methodContent | methodPersonOnly | methodConfirm,
	"mail.vault.passkey.assert":               methodSecret | methodAsksAncestry | methodUnlock | methodConfirm,
	"mail.vault.passkey.create":               methodSecret | methodAsksAncestry | methodUnlock | methodConfirm,
	"mail.vault.put":                          methodContent | methodPersonOnly | methodConfirm,
	"mail.vault.rm":                           methodContent | methodPersonOnly | methodConfirm,
	"mail.vault.used_at":                      methodContent | methodPersonOnly | methodConfirm,
	"mail.waiting_sends":                      methodContent | methodPersonOnly,
	"mcp.enclave":                             methodPlain,                                           // its address and public keys
	"mcp.enclave.token":                       methodSecret | methodTaintsFirst | methodPrivateFirst, // the network's private tools, for an hour
	"member.review.auto_approvals":            methodAsksAncestry,
	"member.review.auto_approvals.set":        methodAsksAncestry | methodConfirm,
	"member.review.current":                   methodAsksAncestry,
	"member.review.devices":                   methodAsksAncestry,
	"member.review.devices.list":              methodAsksAncestry,
	"member.review.devices.preview":           methodAsksAncestry,
	"member.review.network_disclosures":       methodAsksAncestry,
	"member.review.network_disclosures.ack":   methodAsksAncestry | methodConfirm,
	"member.review.pending":                   methodAsksAncestry,
	"member.review.personal_disclosures":      methodAsksAncestry,
	"member.review.personal_disclosures.ack":  methodAsksAncestry | methodConfirm,
	"member.review.personal_disclosures.open": methodAsksAncestry | methodConfirm,
	"members.invite.forget":                   methodAsksAncestry | methodConfirm,
	"members.invite.inviter":                  methodPersonOnly | methodAsksAncestry,
	"members.invite.keep":                     methodAsksAncestry | methodConfirm,
	"members.invite.list":                     methodContent | methodPersonOnly | methodAsksAncestry,
	"members.join.ask":                        methodAsksAncestry | methodConfirm,
	"members.join.state":                      methodPlain,
	"members.joins.read":                      methodPersonOnly | methodAsksAncestry,
	"members.joins.take":                      methodPersonOnly | methodAsksAncestry,
	"models.egresses":                         methodPlain,
	"models.list":                             methodPlain,
	"models.pull":                             methodPlain,
	"models.remove":                           methodPlain,
	"models.set":                              methodAsksAncestry | methodConfirm,
	"models.settings":                         methodPlain,
	"models.tiers.page":                       methodPlain,
	"network.erase":                           methodConfirm,
	"network.erase_unenrolled":                methodConfirm,
	"network.start":                           methodUnlock | methodConfirm,
	"network.unsaved_work":                    methodPlain,
	"network.waiting":                         methodPlain,
	"old_versions.check":                      methodContent | methodPersonOnly,
	"old_versions.delete":                     methodPersonOnly | methodConfirm,
	"old_versions.drops":                      methodContent | methodPersonOnly,
	"old_versions.files":                      methodContent | methodPersonOnly,
	"old_versions.folder":                     methodContent | methodPersonOnly,
	"old_versions.places":                     methodContent | methodPersonOnly,
	"old_versions.stop":                       methodPersonOnly | methodConfirm,
	"pair":                                    methodConfirm,
	"plan.background":                         methodAsksAncestry | methodConfirm,
	"plan.confirm":                            methodAsksAncestry | methodConfirm,
	"plan.connect":                            methodAsksAncestry | methodConfirm,
	"plan.disconnect":                         methodAsksAncestry | methodConfirm,
	"plan.gateway":                            methodAsksAncestry | methodConfirm,
	"plan.ls":                                 methodPlain,
	"plan.retry":                              methodAsksAncestry | methodConfirm,
	"plan.wait":                               methodAsksAncestry | methodConfirm,
	"program.export":                          methodContent | methodAsksAncestry,
	"program.export.decide":                   methodContent | methodAsksAncestry,
	"program.export.editor":                   methodContent | methodAsksAncestry,
	"program.export.propose":                  methodContent | methodAsksAncestry,
	"program.export.review":                   methodContent | methodAsksAncestry,
	"program.favorite":                        methodContent | methodAsksAncestry,
	"program.finishes":                        methodPlain,
	"program.import":                          methodContent | methodAsksAncestry,
	"program.import.review":                   methodContent | methodAsksAncestry,
	"program.instructions":                    methodPersonOnly | methodAsksAncestry, // what a program tells its agents, which no agent edits
	"program.items":                           methodContent | methodTaintsFirst | methodPrivateFirst,
	"program.keep":                            methodAsksAncestry,
	"program.list":                            methodContent | methodTaintsFirst | methodPrivateFirst,
	"program.notify":                          methodContent | methodAsksAncestry,
	"program.pick":                            methodContent | methodAsksAncestry,
	"program.refine":                          methodContent | methodAsksAncestry,
	"program.run":                             methodContent | methodAsksAncestry,
	"program.schedule":                        methodContent | methodAsksAncestry,
	"program.schedule.review":                 methodContent | methodAsksAncestry,
	"program.share":                           methodContent | methodAsksAncestry,
	"program.share.narrow":                    methodContent | methodAsksAncestry,
	"program.share.review":                    methodContent | methodAsksAncestry,
	"program.show":                            methodContent | methodTaintsFirst | methodPrivateFirst,
	"program.single_attempt":                  methodContent | methodAsksAncestry,
	"program.status":                          methodContent | methodTaintsFirst | methodPrivateFirst,
	"program.stop":                            methodContent | methodAsksAncestry,
	"program.template.checks":                 methodContent | methodAsksAncestry,
	"program.template.finding":                methodContent | methodAsksAncestry,
	"program.template.install":                methodContent | methodAsksAncestry,
	"program.template.preview":                methodContent | methodAsksAncestry,
	"program.template.report":                 methodContent | methodAsksAncestry,
	"program.template.resume":                 methodContent | methodAsksAncestry,
	"program.trust":                           methodContent | methodAsksAncestry,
	"program.trust.review":                    methodContent | methodAsksAncestry,
	"program.unschedule":                      methodContent | methodAsksAncestry,
	"program.unshare":                         methodContent | methodAsksAncestry,
	"provider_key.answer":                     methodPersonOnly | methodAsksAncestry | methodConfirm,
	"provider_key.check":                      methodPersonOnly | methodAsksAncestry | methodConfirm,
	"provider_key.choose":                     methodPersonOnly | methodAsksAncestry | methodConfirm,
	"provider_key.connect":                    methodPersonOnly | methodAsksAncestry | methodConfirm,
	"provider_key.enclave":                    methodPersonOnly | methodAsksAncestry,
	"provider_key.enclave.set":                methodPersonOnly | methodAsksAncestry | methodConfirm,
	"provider_key.gateway":                    methodPersonOnly | methodAsksAncestry | methodConfirm,
	"provider_key.keep":                       methodPersonOnly | methodAsksAncestry | methodConfirm,
	"provider_key.list":                       methodPersonOnly | methodAsksAncestry,
	"provider_key.members":                    methodPersonOnly | methodAsksAncestry,
	"provider_key.members.set":                methodPersonOnly | methodAsksAncestry | methodConfirm,
	"provider_key.recheck":                    methodPersonOnly | methodAsksAncestry,
	"provider_key.remove":                     methodPersonOnly | methodAsksAncestry | methodConfirm,
	"provider_key.text":                       methodPersonOnly | methodAsksAncestry,
	"provider_key.usage":                      methodPersonOnly | methodAsksAncestry,
	"record.attest":                           methodAsksAncestry | methodConfirm,
	"record.cost":                             methodPlain,
	"record.disclose":                         methodContent | methodAsksAncestry | methodConfirm,
	"record.disclose.plan":                    methodContent | methodAsksAncestry,
	"record.erase":                            methodAsksAncestry | methodConfirm,
	"record.erase.plan":                       methodAsksAncestry,
	"record.export":                           methodContent | methodTaints,
	"record.export.follow":                    methodContent | methodTaints | methodConfirm,
	"record.hidden":                           methodPlain,
	"record.hidden.show":                      methodAsksAncestry | methodConfirm,
	"record.log.checkpoint":                   methodPlain,
	"record.log.off":                          methodConfirm,
	"record.log.on":                           methodConfirm,
	"record.log.refused":                      methodContent | methodPersonOnly,
	"record.log.refused.forget":               methodPersonOnly | methodConfirm,
	"record.log.refused.open":                 methodContent | methodPersonOnly,
	"record.log.status":                       methodPlain,
	"record.model.set":                        methodAsksAncestry | methodConfirm,
	"record.model.show":                       methodPlain,
	"record.open":                             methodContent | methodAsksAncestry | methodConfirm,
	"record.retention.plan":                   methodAsksAncestry,
	"record.retention.set":                    methodAsksAncestry | methodConfirm,
	"record.retention.show":                   methodPlain,
	"record.vault":                            methodConfirm,
	"record.vault.wants":                      methodPlain,
	"recovery.open_vault":                     methodConfirm,
	"recovery.recover":                        methodConfirm,
	"redactions.decide":                       methodAsksAncestry | methodConfirm,
	"redactions.display":                      methodPersonOnly | methodAsksAncestry, // whether a guessed text is a secret of the person's
	"redactions.drop":                         methodAsksAncestry | methodConfirm,
	"redactions.list":                         methodAsksAncestry,
	"redactions.preview":                      methodAsksAncestry,
	"redactions.redact":                       methodAsksAncestry | methodConfirm,
	"redactions.rotate":                       methodAsksAncestry | methodConfirm,
	"redactions.stores":                       methodPersonOnly | methodAsksAncestry,
	"redactions.stores.redact":                methodAsksAncestry | methodConfirm,
	"runs.answer":                             methodContent | methodAsksAncestry | methodTaints | methodConfirm,
	"runs.list":                               methodContent | methodAsksAncestry | methodTaints,
	"runs.offers":                             methodContent | methodAsksAncestry | methodTaints,
	"runs.start":                              methodContent | methodAsksAncestry | methodTaints,
	"runs.steer":                              methodContent | methodAsksAncestry | methodTaints,
	"runs.stop":                               methodContent | methodAsksAncestry | methodTaints,
	"search":                                  methodContent | methodTaints,
	"search.agents":                           methodContent | methodTaints,
	"search.policy":                           methodPlain,
	"search.status":                           methodPlain,
	"search.sync":                             methodPlain,
	"search.verify":                           methodContent | methodGuarded | methodTaints, // each hit it opens is a read of that file
	"secrets.add":                             methodAsksAncestry | methodConfirm,
	"secrets.choices":                         methodAsksAncestry,
	"secrets.list":                            methodAsksAncestry,
	"secrets.remove":                          methodAsksAncestry | methodConfirm,
	"settings.confirm":                        methodAsksAncestry | methodConfirm,
	"settings.review":                         methodContent | methodPersonOnly,
	"share.add":                               methodConfirm,
	"share.list":                              methodPlain,
	"share.rm":                                methodPlain,
	"sidecar.enrollment":                      methodPlain,
	"sidecar.foreground":                      methodConfirm,
	"sidecar.paused":                          methodPlain,
	"sidecar.run_window":                      methodConfirm,
	"skills.find":                             methodContent | methodGuarded, // an untrusted skill of the person's own taints; the library's go on as ours do (Q-SKL-7)
	"skills.get":                              methodConfirm,
	"skills.keep":                             methodPersonOnly,
	"skills.library":                          methodAsksAncestry, // an agent may only turn it off, for its own session
	"skills.remove":                           methodConfirm,
	"skills.status":                           methodPlain,
	"skills.update":                           methodPlain,
	"socket.dial":                             methodConfirm,
	"socket.drain":                            methodPlain,
	"socket.list":                             methodPlain,
	"socket.listen":                           methodConfirm,
	"socket.listeners":                        methodPlain,
	"socket.local":                            methodPlain,
	"ssh.run_command":                         methodContent | methodAsksAncestry | methodTaints,
	"status":                                  methodPlain,
	"status.context":                          methodPlain,
	"status.coverage":                         methodPlain,
	"status.directory":                        methodPlain,
	"status.disclosures":                      methodPlain,
	"status.discovery":                        methodPlain,
	"status.hooks":                            methodPlain,
	"status.infer":                            methodPlain,
	"status.lfs_prune":                        methodPlain,
	"status.listeners":                        methodPlain,
	"status.path_epoch":                       methodPlain,
	"status.prefix":                           methodPlain,
	"status.settings":                         methodPlain,
	"status.shared_blocks":                    methodPlain,
	"status.telemetry":                        methodPlain,
	"status.versionless":                      methodContent | methodPersonOnly,
	"storage.bring_back.act":                  methodConfirm,
	"storage.bring_back.page":                 methodPersonOnly, // names out of files that no rule of this network holds yet
	"storage.cache":                           methodPlain,
	"storage.answer_removed_device":           methodConfirm,
	"storage.approve_second":                  methodConfirm,
	"storage.cap":                             methodConfirm,
	"storage.cancel_move":                     methodConfirm,
	"storage.conflicts":                       methodContent | methodPersonOnly,
	"storage.conflicts.save":                  methodContent | methodPersonOnly,
	"storage.conflicts.take":                  methodPersonOnly | methodConfirm,
	"storage.copies.act":                      methodConfirm,
	"storage.copies.begin":                    methodConfirm,
	"storage.copies.finish":                   methodConfirm,
	"storage.copies.page":                     methodPlain,
	"storage.designate":                       methodConfirm,
	"storage.enclave":                         methodPlain,
	"storage.enclave.unlock":                  methodConfirm,
	"storage.export":                          methodPlain,
	"storage.go_on_without":                   methodConfirm,
	"storage.import":                          methodConfirm,
	"storage.join":                            methodConfirm,
	"storage.join.act":                        methodConfirm,
	"storage.join.page":                       methodPlain,
	"storage.join_status":                     methodPlain,
	"storage.keep_offline":                    methodPlain,
	"storage.kept":                            methodPlain,
	"storage.kept.contents":                   methodPlain,
	"storage.kept.delete":                     methodConfirm,
	"storage.left":                            methodContent | methodPersonOnly, // files' paths
	"storage.left.export":                     methodContent | methodTaints | methodConfirm,
	"storage.look_for_team":                   methodPlain,
	"storage.look_home":                       methodPlain,
	"storage.migrate":                         methodConfirm,
	"storage.migrations":                      methodPlain,
	"storage.pair":                            methodConfirm,
	"storage.pair.begin":                      methodConfirm,
	"storage.pair.finish":                     methodConfirm,
	"storage.pairings":                        methodPlain,
	"storage.pause":                           methodConfirm,
	"storage.pause_session":                   methodConfirm,
	"storage.restore.cancel":                  methodConfirm,
	"storage.restore.check":                   methodConfirm,
	"storage.restore.continue":                methodConfirm,
	"storage.restore.give_up":                 methodConfirm,
	"storage.restore.let_go":                  methodConfirm,
	"storage.restore.start":                   methodConfirm,
	"storage.restore.start_new":               methodConfirm,
	"storage.restore.status":                  methodPlain,
	"storage.resume":                          methodConfirm,
	"storage.status":                          methodPlain,
	"storage.unpair":                          methodConfirm,
	"storage.unpair.begin":                    methodConfirm,
	"storage.unpair.finish":                   methodConfirm,
	"support.agent_report":                    methodPlain,
	"support.agent_send":                      methodPlain,
	"support.auto":                            methodPersonOnly | methodAsksAncestry,
	"support.auto_preview":                    methodContent | methodPersonOnly | methodAsksAncestry,
	"support.auto_set":                        methodAsksAncestry | methodConfirm,
	"support.caller":                          methodAsksAncestry,
	"support.delete":                          methodContent | methodAsksAncestry | methodConfirm,
	"support.discard":                         methodContent | methodAsksAncestry | methodConfirm,
	"support.erase":                           methodContent | methodAsksAncestry | methodConfirm,
	"support.erase_progress":                  methodContent | methodAsksAncestry,
	"support.export":                          methodContent | methodAsksAncestry,
	"support.logs":                            methodContent | methodAsksAncestry,
	"support.ls":                              methodContent | methodAsksAncestry,
	"support.mark_read":                       methodContent | methodAsksAncestry | methodConfirm,
	"support.page":                            methodPlain,
	"support.reading_scope":                   methodPlain,
	"support.report":                          methodContent | methodAsksAncestry | methodConfirm,
	"support.resend":                          methodContent | methodAsksAncestry | methodConfirm,
	"support.send":                            methodContent | methodAsksAncestry | methodConfirm,
	"support.set":                             methodContent | methodAsksAncestry | methodConfirm,
	"support.settings":                        methodPlain,
	"support.show":                            methodContent | methodAsksAncestry | methodTaints,
	"support.state":                           methodPlain,
	"support.state_watch":                     methodPlain,
	"support.wake":                            methodPlain,
	"support.watch":                           methodContent | methodTaints,
	"takeout.cancel":                          methodPersonOnly | methodConfirm,
	"takeout.clear_done":                      methodPersonOnly | methodConfirm,
	"takeout.clear_stopped":                   methodPersonOnly | methodConfirm,
	"takeout.go_on":                           methodPersonOnly | methodAsksAncestry | methodConfirm,
	"takeout.measure":                         methodContent | methodPersonOnly,
	"takeout.room":                            methodContent | methodPersonOnly | methodConfirm,
	"takeout.start":                           methodPersonOnly | methodAsksAncestry | methodConfirm,
	"takeout.status":                          methodContent | methodPersonOnly,
	"team.access":                             methodContent | methodPersonOnly,
	"team.access.check":                       methodContent | methodPersonOnly,
	"team.access.edit.plan":                   methodContent | methodPersonOnly,
	"team.access.edit.save":                   methodAsksAncestry | methodConfirm,
	"team.access.sessions.plan":               methodContent | methodPersonOnly,
	"team.access.sessions.save":               methodAsksAncestry | methodConfirm,
	"team.access.taken.see":                   methodAsksAncestry | methodConfirm,
	"team.agents":                             methodContent | methodPersonOnly,
	"team.agents.answer":                      methodAsksAncestry | methodConfirm,
	"team.agents.answers":                     methodContent | methodPersonOnly,
	"team.agents.ask":                         methodAsksAncestry | methodConfirm,
	"team.agents.cancel":                      methodAsksAncestry | methodConfirm,
	"team.agents.end":                         methodAsksAncestry | methodConfirm,
	"team.agents.page":                        methodContent | methodPersonOnly,
	"team.agents.show":                        methodAsksAncestry | methodConfirm,
	"team.agents.stop":                        methodAsksAncestry | methodConfirm,
	"team.agents.task":                        methodAsksAncestry | methodConfirm,
	"team.agents.use":                         methodContent | methodPersonOnly,
	"team.changes.sign":                       methodConfirm,
	"team.changes.sign.begin":                 methodConfirm,
	"team.changes.sign.finish":                methodConfirm,
	"team.directory":                          methodContent | methodPersonOnly,
	"team.directory.follow":                   methodConfirm,
	"team.directory.follow.begin":             methodConfirm,
	"team.directory.follow.finish":            methodConfirm,
	"team.directory.follow.plan":              methodContent | methodPersonOnly,
	"team.own":                                methodPersonOnly,
	"team.read.roles":                         methodPlain,
	"team.read.scope":                         methodPlain,
	"team.read.wait":                          methodPlain,
	"team.rights.change":                      methodConfirm,
	"team.rights.change.begin":                methodConfirm,
	"team.rights.change.finish":               methodConfirm,
	"team.rights.plan":                        methodContent | methodPersonOnly,
	"team.roles.change":                       methodConfirm,
	"team.roles.change.begin":                 methodConfirm,
	"team.roles.change.finish":                methodConfirm,
	"team.roles.on":                           methodAsksAncestry | methodConfirm,
	"team.roles.on.plan":                      methodContent | methodPersonOnly,
	"team.roles.plan":                         methodContent | methodPersonOnly,
	"telemetry.reload":                        methodPlain,
	"threads.ack":                             methodContent | methodAsksAncestry,
	"threads.apply":                           methodContent | methodAsksAncestry | methodConfirm,
	"threads.folder":                          methodContent | methodAsksAncestry | methodConfirm,
	"threads.folderCoverage":                  methodContent | methodAsksAncestry,
	"threads.folders":                         methodContent | methodAsksAncestry,
	"threads.list":                            methodContent | methodAsksAncestry,
	"threads.policies":                        methodContent | methodAsksAncestry,
	"threads.preview":                         methodContent | methodAsksAncestry,
	"threads.revoke":                          methodContent | methodAsksAncestry | methodConfirm,
	"threads.watch":                           methodContent | methodAsksAncestry,
	"threads.weekly":                          methodContent | methodAsksAncestry | methodConfirm,
	"timezone.set":                            methodAsksAncestry | methodConfirm,
	"timezone.show":                           methodPlain,
	"tls.account.create":                      methodConfirm,
	"tls.account.roll":                        methodConfirm,
	"tls.account.status":                      methodPlain,
	"tls.charges_ended":                       methodConfirm,
	"tls.edge_login.sign":                     methodSecret | methodPersonOnly | methodConfirm,
	"tls.key.rotate":                          methodConfirm,
	"tls.name_choices":                        methodPersonOnly,
	"tls.name_forget":                         methodPersonOnly,
	"tls.name_check":                          methodPersonOnly,
	"tls.name_link":                           methodPersonOnly,
	"tls.name_publish":                        methodPersonOnly,
	"tls.name_stop":                           methodPersonOnly,
	"tls.names":                               methodPersonOnly,
	"tls.publish":                             methodPersonOnly,
	"tls.set_invites":                         methodConfirm,
	"tls.set_routes":                          methodConfirm,
	"tls.set_sign_in":                         methodConfirm,
	"tls.sign_in_state":                       methodPlain,
	"tls.status":                              methodPlain,
	"tls.unpublish":                           methodPlain,
	"tun.down":                                methodConfirm,
	"tun.ip":                                  methodPlain,
	"tun.ip.assign":                           methodAsksAncestry | methodConfirm,
	"tun.status":                              methodAsksAncestry, // an agent's answer is what TunnelView.ForAgent leaves (tunnel_view_agent.go): the tunnel whole, and nothing of the computer beside it, of what bridge_list hides, or of a member's words
	"tun.up":                                  methodConfirm,
	"tune.back":                               methodPersonOnly | methodConfirm,
	"tune.estimate":                           methodAsksAncestry, // an agent's answer leaves out what the person entered for their own key
	"tune.file":                               methodAsksAncestry, // numbers of our own tasks; an agent's answer leaves out a model's own name, which may be the person's word
	"tune.forget":                             methodPersonOnly | methodConfirm,
	"tune.go":                                 methodPersonOnly | methodConfirm,
	"tune.models":                             methodAsksAncestry, // and why a key's model can't be used
	"tune.send":                               methodPersonOnly | methodConfirm,
	"tune.start":                              methodPersonOnly | methodConfirm,
	"tune.status":                             methodAsksAncestry, // states, counts and amounts, under the names models.list gives; an agent's answer has no amount of an own key
	"tune.stop":                               methodPersonOnly | methodConfirm,
	"tune.use":                                methodPersonOnly | methodConfirm,
	"unlock":                                  methodPlain,
	"update.caller":                           methodAsksAncestry,
	"web_search":                              methodContent | methodTaints,
}

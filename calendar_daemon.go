//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's calendar link methods (DESIGN-COMPUTE §15.1, §15.3, §23.6; D-CORE-13; MAILCAL-M13-04): what `ur calendar
// link` and a remote-mode app's Calendar() call, on desktop legs only, each on its call's network (§5.8's network
// rule) through its Sidecar, beside the other control methods:
//
//	calendar.link.ls        the member's links as their views: never a secret, a user name or an ics path
//	calendar.link.member    the same views, where the member the app expects is the one this device's verified
//	                        admission names (CalendarLinksForMember); any other reads nothing
//	calendar.link.check     the save's check (CheckCalendarLink), writing nothing: what the save screen shows, a
//	                        private name's key to pin among it; the secret rides the call's params from /dev/tty or
//	                        the app's secure field and is cleared after
//	calendar.link.set       a Confirm method: the check run again and the link saved (SaveCalendarLink), the person's
//	                        act on /dev/tty or in an app's UI
//	calendar.link.rm        a Confirm method: the link's repo deleted, the answer naming where its provider revokes it
//	calendar.link.default   a Confirm method: the link made the member's default
//	calendar.link.replace   the links a revocation or a leaving member leaves to replace (CalendarLinksToReplace)
//	calendar.list           the person's own events as calendar_list reads them (CalendarTools.PersonList), from
//	                        DaemonCalendarListMethods: each run the caller's process ancestry binds tainted, fsynced,
//	                        before any calendar is read (D-MCP-23), and marked limited_use before a limited_use
//	                        connection's calendar is (§25.10), a caller whose pid the system did not report refused
//	                        with nothing read; not a Confirm method, since it changes nothing
//
// ur daemon registers them (cli/cmd_calendar_methods.go), with check, set, rm and default refused to a caller with a
// harness process among its ancestors, so an agent's shell can neither save, remove nor redirect a link; ur
// native-host relays none. A refusal is the reply {"refusal": {"code"}}: a CalendarError's code, or the store's
// (unconfirmed, max_count, not_found, refused, invalid, unbuilt, incomplete), naming no value. Safe for concurrent use.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// The parse error a link method answers for params that do not read.
var errDaemonCalendarParams = errors.New("calendar: the params do not read")

// The daemon's calendar link methods (see the file header), check, set, rm and default unguarded: cli's guard refuses
// them under a harness before they run.
func DaemonCalendarMethods() []*DaemonMethod {
	answer := func(result any, err error) (any, error) {
		if err == nil {
			return result, nil
		}
		if code := CalendarLinkRefusalCode(err); code != "" {
			reply := &DaemonCalendarRefusalReply{Refusal: &DaemonCalendarRefusal{Code: code}}
			if saved, ok := result.(*CalendarLinkSaveResult); ok && saved != nil {
				reply.Check = saved.Check
			}
			return reply, nil
		}
		return nil, err
	}
	sidecarOf := func(call *DaemonCall, params any) (*Sidecar, error) {
		if err := decodeDaemonSocketParams(call, params); err != nil {
			return nil, fmt.Errorf("%w: %w", errDaemonCalendarParams, err)
		}
		if call.Sidecar == nil {
			return nil, fmt.Errorf("%w: no network's sidecar", errDaemonCalendarParams)
		}
		return call.Sidecar, nil
	}
	linkArgs := func(params *DaemonCalendarLinkParams) *CalendarLinkCheckArgs {
		return &CalendarLinkCheckArgs{
			Label:      params.Label,
			Form:       params.Form,
			Address:    params.Address,
			Username:   params.Username,
			Secret:     []byte(params.Secret),
			Egress:     params.Egress,
			Pin:        params.Pin,
			Calendar:   params.Calendar,
			Default:    params.Default,
			Connection: params.Connection,
		}
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodCalendarLinkLs,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				sidecar, err := sidecarOf(call, &DaemonCalendarParams{})
				if err != nil {
					return nil, err
				}
				sidecar.wantConnectionServices()
				return answer(sidecar.CalendarLinks(ctx))
			},
		},
		{
			Name:    DaemonMethodCalendarLinkMember,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonCalendarMemberParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(sidecar.CalendarLinksForMember(ctx, params.MemberId))
			},
		},
		{
			Name:    DaemonMethodCalendarLinkCheck,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonCalendarLinkParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				args := linkArgs(params)
				defer clear(args.Secret)
				return answer(sidecar.CheckCalendarLink(ctx, args))
			},
		},
		{
			Name:    DaemonMethodCalendarLinkSet,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonCalendarLinkParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				args := linkArgs(params)
				defer clear(args.Secret)
				return answer(sidecar.SaveCalendarLink(ctx, args, call.Confirmed))
			},
		},
		{
			Name:    DaemonMethodCalendarLinkRm,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonCalendarLabelParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(sidecar.RemoveCalendarLink(ctx, params.Label, call.Confirmed))
			},
		},
		{
			Name:    DaemonMethodCalendarLinkDefault,
			Network: true,
			Confirm: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonCalendarLabelParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				return answer(sidecar.SetDefaultCalendarLink(ctx, params.Label, call.Confirmed))
			},
		},
		{
			Name:    DaemonMethodCalendarLinkReplace,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonCalendarReplaceParams{}
				sidecar, err := sidecarOf(call, params)
				if err != nil {
					return nil, err
				}
				args := &CalendarReplaceArgs{RevokedSidecarId: params.RevokedSidecarId,
					EnclaveIncarnationEnded: params.EnclaveIncarnationEnded, LeavingMember: params.LeavingMember}
				if 0 < params.RevokedAtMs {
					args.RevokedAt = time.UnixMilli(params.RevokedAtMs)
				}
				return answer(sidecar.CalendarLinksToReplace(ctx, args))
			},
		},
	}
}

// A caller whose process the system did not report, so no taint could reach the runs above it: no event is read for it.
var errDaemonCalendarCallerUnread = errors.New("calendar: the caller's process cannot be read, so no event is returned")

// The locale a disclosure's summary is named in, where calendar.list refuses a use the person has not acknowledged.
const daemonCalendarDisclosureLocale = "en"

// What calendar.list reads and taints through, for the call's Sidecar. A nil field takes the Sidecar's own.
type DaemonCalendarListBackends struct {
	// The network's calendar tools: Sidecar.CalendarTools.
	Tools func(sidecar *Sidecar) (*CalendarTools, error)
	// Taints, fsynced, each run of the network whose harness process is an ancestor of pid: Sidecar.TaintAncestorRuns.
	TaintAncestors func(ctx context.Context, sidecar *Sidecar, pid int) error
	// Holds a link reached through a connection to its service's disclosure: the Sidecar's ComputeDisclosureCheck, whose
	// absence refuses every such link.
	Disclosure func(ctx context.Context, sidecar *Sidecar, id string) error
	// Gives, fsynced, each run of the network whose harness process is an ancestor of pid the limited_use mark, before a
	// limited_use connection's calendar is read, and refuses it to a harness whose model calls aren't checked against that:
	// Sidecar.AncestorRunsHeld, then MarkAncestorRuns.
	MarkAncestors func(ctx context.Context, sidecar *Sidecar, pid int) error
}

// calendar.list over backends (see the file header), which ur daemon registers beside DaemonCalendarMethods.
func DaemonCalendarListMethods(backends *DaemonCalendarListBackends) []*DaemonMethod {
	if backends == nil {
		backends = &DaemonCalendarListBackends{}
	}
	toolsOf := backends.Tools
	if toolsOf == nil {
		toolsOf = func(sidecar *Sidecar) (*CalendarTools, error) {
			return sidecar.CalendarTools()
		}
	}
	taintAncestors := backends.TaintAncestors
	if taintAncestors == nil {
		taintAncestors = func(ctx context.Context, sidecar *Sidecar, pid int) error {
			return sidecar.TaintAncestorRuns(ctx, pid)
		}
	}
	markAncestors := backends.MarkAncestors
	if markAncestors == nil {
		markAncestors = func(ctx context.Context, sidecar *Sidecar, pid int) error {
			if err := sidecar.AncestorRunsHeld(ctx, pid); err != nil {
				return err
			}
			return sidecar.MarkAncestorRuns(ctx, pid, RunMarkLimitedUse)
		}
	}
	disclosure := backends.Disclosure
	if disclosure == nil {
		disclosure = func(ctx context.Context, sidecar *Sidecar, id string) error {
			check, err := sidecar.ComputeDisclosureCheck()
			if err != nil {
				return err
			}
			return check.Require(ctx, id, daemonCalendarDisclosureLocale)
		}
	}
	return []*DaemonMethod{
		{
			Name:    DaemonMethodCalendarList,
			Network: true,
			Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
				params := &DaemonCalendarListParams{}
				if err := decodeDaemonSocketParams(call, params); err != nil {
					return nil, fmt.Errorf("%w: %w", errDaemonCalendarParams, err)
				}
				if call.Sidecar == nil {
					return nil, fmt.Errorf("%w: no network's sidecar", errDaemonCalendarParams)
				}
				// the pid the system reports for the socket's peer, never one the caller wrote (§5.8)
				pid := 0
				if call.Hello != nil {
					pid = int(call.Hello.PeerPid)
				}
				if pid <= 0 {
					return nil, errDaemonCalendarCallerUnread
				}
				// agents and programs read events too, on schedules of their own, so a read alone brings no fetch forward
				if gate := call.Sidecar.connectionServicesGate(); gate != nil {
					gate.Want()
				}
				tools, err := toolsOf(call.Sidecar)
				if err != nil {
					return nil, err
				}
				result, err := tools.PersonList(ctx, &CalendarPersonListArgs{
					Request: &params.CalendarListRequest,
					Taint: func(ctx context.Context) error {
						return taintAncestors(ctx, call.Sidecar, pid)
					},
					Disclosure: func(ctx context.Context, id string) error {
						return disclosure(ctx, call.Sidecar, id)
					},
					MarkRead: func(ctx context.Context) error {
						return markAncestors(ctx, call.Sidecar, pid)
					},
				})
				if code := CalendarErrorCodeOf(err); code != "" {
					return &DaemonCalendarRefusalReply{Refusal: &DaemonCalendarRefusal{Code: string(code)}}, nil
				}
				if err != nil {
					return nil, err
				}
				return result, nil
			},
		},
	}
}

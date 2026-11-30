//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The daemon's calendar link methods (DESIGN-COMPUTE §15.1, §15.3, §23.6; D-CORE-13; MAILCAL-M13-04): what `ur calendar
// link` and a remote-mode app's Calendar() call, on desktop legs only, each on its call's network (§5.8's network
// rule) through its Sidecar, beside the other control methods:
//
//	calendar.link.ls        the member's links as their views: never a secret, a user name or an ics path
//	calendar.link.check     the save's check (CheckCalendarLink), writing nothing: what the save screen shows, a
//	                        private name's key to pin among it; the secret rides the call's params from /dev/tty or
//	                        the app's secure field and is cleared after
//	calendar.link.set       a Confirm method: the check run again and the link saved (SaveCalendarLink), the person's
//	                        act on /dev/tty or in an app's UI
//	calendar.link.rm        a Confirm method: the link's repo deleted, the answer naming where its provider revokes it
//	calendar.link.default   a Confirm method: the link made the member's default
//	calendar.link.replace   the links a revocation or a leaving member leaves to replace (CalendarLinksToReplace)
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
			Label:    params.Label,
			Form:     params.Form,
			Address:  params.Address,
			Username: params.Username,
			Secret:   []byte(params.Secret),
			Egress:   params.Egress,
			Pin:      params.Pin,
			Calendar: params.Calendar,
			Default:  params.Default,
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
				return answer(sidecar.CalendarLinks(ctx))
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

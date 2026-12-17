//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Network-scoped T18 and ur program calls. As with program.share, a
// harness descendant needs a person's terminal confirmation before
// any review. An approval submission always needs that confirmation.
package sidecar

import (
	"context"
	jsonv2 "encoding/json/v2"
)

// The local control server serves only its own hosted networks.
func ProgramScheduleDaemonMethods(daemon *Daemon) []*DaemonMethod {
	if daemon == nil {
		return nil
	}
	return programScheduleMethods(func(ctx context.Context, call *DaemonCall, network string) (*ProgramSchedules, error) {
		networkId, err := daemon.ResolveNetwork(call.Hello, network)
		if err != nil {
			return nil, err
		}
		local, ok := daemon.SidecarForNetwork(networkId)
		if !ok {
			return nil, &DaemonNetworkError{Reason: "unknown", Networks: daemon.hostedNetworkNames()}
		}
		if listenersSidecarTagged(local) {
			return nil, ErrProgramPersonAct
		}
		return local.ProgramSchedules()
	}, programDaemonUnderHarness(daemon))
}

// Read a single typed request and check the caller before resolving the
// selected member or entering any record path.
func programScheduleMethods(resolve func(context.Context, *DaemonCall, string) (*ProgramSchedules, error), underHarness func(context.Context, *DaemonCall) bool) []*DaemonMethod {
	read := func(ctx context.Context, call *DaemonCall, params any) error {
		if call == nil || call.Hello == nil || call.Hello.Mode != DaemonModeControl {
			return ErrProgramPersonAct
		}
		if err := jsonv2.Unmarshal(call.Params, params, jsonv2.RejectUnknownMembers(true)); err != nil {
			return ErrProgramStandingInvalid
		}
		if !call.Confirmed && (underHarness == nil || underHarness(ctx, call)) {
			return ErrProgramPersonAct
		}
		return nil
	}
	return []*DaemonMethod{
		{Name: DaemonMethodProgramScheduleReview, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramScheduleReviewParams
			if err := read(ctx, call, &params); err != nil {
				return nil, err
			}
			if params.Schedule == nil {
				return nil, ErrProgramStandingInvalid
			}
			program, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			schedules, err := resolve(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			if params.Schedule.Runner == "" {
				devices, err := schedules.devices()
				if err != nil {
					return nil, err
				}
				if devices == nil || devices.SidecarId == (Id{}) {
					return nil, ErrProgramVaultUnavailable
				}
				params.Schedule.Runner = devices.SidecarId.String()
			}
			return schedules.Review(ctx, program, params.Schedule)
		}},
		{Name: DaemonMethodProgramSchedule, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramScheduleParams
			if err := read(ctx, call, &params); err != nil {
				return nil, err
			}
			if !call.Confirmed {
				return nil, ErrProgramPersonAct
			}
			if params.Review == "" {
				return nil, ErrProgramStandingInvalid
			}
			schedules, err := resolve(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return schedules.Schedule(ctx, params.Review)
		}},
		{Name: DaemonMethodProgramUnschedule, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params DaemonProgramUnscheduleParams
			if err := read(ctx, call, &params); err != nil {
				return nil, err
			}
			program, err := programDaemonId(params.Program)
			if err != nil {
				return nil, err
			}
			schedules, err := resolve(ctx, call, params.Network)
			if err != nil {
				return nil, err
			}
			return schedules.Unschedule(ctx, program)
		}},
	}
}

// Bind a local Harness host to the verified daemon instance, never to
// a caller-selected runner id. The host owns the lifetime and supplies a
// terminal execution path with standing approval and pause enforcement.
// There is intentionally no control operation which starts this watch.
func (self *Daemon) WatchProgramSchedules(ctx context.Context, networkId Id, run func(context.Context, *ProgramScheduledStart) error, report func(ProgramScheduleNotice)) error {
	local, ok := self.SidecarForNetwork(networkId)
	if !ok || local == nil || run == nil || report == nil {
		return ErrProgramScheduleRefused
	}
	standing, err := local.ProgramStanding()
	if err != nil {
		return err
	}
	identity := local.Identity()
	if identity == nil {
		return ErrProgramScheduleRefused
	}
	device := identity.SidecarId
	scheduler := &ProgramScheduler{
		Standing: standing, Clock: local.settings.ClockOrReal(), review: local.programStandingReview, runner: local, RunnerId: device, Run: run, Decision: local.programScheduleDecision,
		Eligible: func(ctx context.Context, id Id) error {
			current, ok := self.SidecarForNetwork(networkId)
			if !ok || current != local || id != device || listenersSidecarTagged(local) {
				return ErrProgramScheduleRefused
			}
			devices, err := local.programPageDevices()
			if err != nil {
				return err
			}
			if devices == nil || devices.Devices == nil || devices.SidecarId != device {
				return ErrProgramScheduleRefused
			}
			readers := *devices.Devices
			readers.Daemon = func(candidate Id) bool { return candidate == device }
			if err := ProgramCommunityMayRun(&readers, device); err != nil {
				return err
			}
			return ctx.Err()
		},
	}
	return scheduler.Watch(ctx, report)
}

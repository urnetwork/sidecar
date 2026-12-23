//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

package sidecar

import (
	"context"
	"fmt"
	"strings"
)

// Hosts an agents' enclave's programs as HostEnclavePrograms does, and also gives report what its schedules came to and
// why one was refused. No view shows those words, so no release build passes them on.
func (self *Sidecar) HostReportedEnclaveProgramsForTest(ctx context.Context, enclaveId Id, report func(ProgramScheduleNotice)) (func(), error) {
	if report == nil {
		return nil, ErrProgramScheduleRefused
	}
	return self.hostEnclavePrograms(ctx, enclaveId, report)
}

// What this agents' enclave reads now of the schedules it hosts, a line for each step its watch takes without a word:
// the monitor and its generation, the vault's newest schedules and what stands against a start of each of its own.
func (self *Sidecar) DescribeEnclaveProgramsForTest(ctx context.Context) string {
	lines := []string{}
	add := func(format string, values ...any) { lines = append(lines, fmt.Sprintf(format, values...)) }
	component := (*programScheduleComponent)(nil)
	if leg, ok := self.leg.(*sidecarConnectLeg); ok {
		for _, listed := range leg.componentList() {
			if found, ok := listed.(*programScheduleComponent); ok {
				component = found
			}
		}
	}
	if component == nil {
		add("no schedule monitor")
	} else {
		component.stateLock.Lock()
		generation := component.current
		component.stateLock.Unlock()
		if generation == nil {
			add("the monitor has no generation")
		} else {
			add("the monitor's generation: %v, %d schedules followed, hosted %t", generation.ctx.Err(), generation.count.Load(), component.hosted())
		}
	}
	if follower := self.ConfigFollower(); follower == nil {
		add("no follower")
	} else {
		client := follower.Client()
		add("the follower is %v, its client is there: %t", follower.state.Value(), client != nil)
	}
	record, err := self.Record()
	if err != nil {
		add("no record: %v", err)
		return strings.Join(lines, "\n")
	}
	store, err := self.ProgramStore()
	if err != nil {
		add("no programs: %v", err)
		return strings.Join(lines, "\n")
	}
	runner := record.writer.sidecarId
	store.scheduleReader = runner
	view, err := readProgramScheduleView(ctx, record, store)
	if err != nil {
		add("the vault's schedules: %v", err)
		return strings.Join(lines, "\n")
	}
	add("the vault holds %d schedules in %d versions", len(view.history.heads), len(view.history.entries))
	for id, head := range view.history.heads {
		add("%s: state %d, %q in %s, for this runner: %t", id, head.body.GetState(), head.body.GetTrigger(), head.body.GetZone(), recordIdOf(head.body.GetRunnerSidecarId()) == runner)
		canonical, err := self.programScheduleDecision(ctx, recordIdOf(head.body.GetApprovalId()))
		add("  its approval: %d bytes, %v", len(canonical), err)
		standing, broken := self.ProgramStanding()
		if err != nil || len(canonical) == 0 || broken != nil || standing == nil {
			continue
		}
		start, err := standing.Check(ctx, recordIdOf(head.body.GetApprovalId()), canonical, head.body)
		if start == nil {
			add("  a start of it: %v", err)
			continue
		}
		add("  a start of it: verdict %v, %q", start.Verdict, start.Reason)
		if start.Version != nil {
			_, err := self.programReviewersAt(ctx, start.Version.Program, start.Version.EntryId, store)
			add("  its reviewers: %v", err)
		}
		installs, err := standing.templateScheduleInstalls(ctx, id)
		add("  the installs it asks for: %d, %v", len(installs), err)
	}
	return strings.Join(lines, "\n")
}

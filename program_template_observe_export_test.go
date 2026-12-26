//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's own way to a run that saves what its checks found.
package sidecar

import "context"

// Runs the one due occurrence of schedule as the installed daemon does. The run saves one finding of its template's
// first check, whose entry this returns.
func ObserveProgramTemplateForTest(ctx context.Context, scheduler *ProgramScheduler, schedule Id) (*ProgramScheduleResult, Id, error) {
	scheduler.runner = &Sidecar{identity: &SidecarIdentity{SidecarId: scheduler.RunnerId}}
	scheduler.review = func(context.Context, *HarnessCall) (*programStandingDecision, error) {
		return nil, ErrProgramStandingNotCovered
	}
	var observed Id
	scheduler.Run = func(ctx context.Context, start *ProgramScheduledStart) (err error) {
		rule := templateCheckName(start.Version.Program.Template.Checks[0])
		observed, err = scheduler.observeTemplateChecks(ctx, start, []templateObservation{{Rule: rule, FindingId: NewId()}})
		return err
	}
	result, err := scheduler.RunDue(ctx, schedule)
	return result, observed, err
}

// What a person's tap writes who marks the first finding of the program's entry as not useful, as reviewed now.
func MarkProgramTemplateFindingForTest(ctx context.Context, standing *ProgramStanding, program, entry Id) (func() error, error) {
	record, store, err := standing.open()
	if err != nil {
		return nil, err
	}
	record.programWriteLock.Lock()
	defer record.programWriteLock.Unlock()
	write, err := store.healthWrite(ctx, program, entry)
	if err != nil {
		return nil, err
	}
	version := write.previous.version
	rule := version.health.Rules[0]
	request := &ProgramTemplateCheckRequest{ProgramId: program, EntryId: entry, Rule: rule.Rule, FindingId: &rule.Findings[0].Id}
	limit := store.settings.TemplateMaxByteCount
	next, err := request.change(version, version.health, false, true, limit)
	if err != nil {
		return nil, err
	}
	reviewed, err := next.encode(version.Program.Template, limit)
	if err != nil {
		return nil, err
	}
	return func() error { return store.replaceTemplateHealth(ctx, request, false, reviewed) }, nil
}

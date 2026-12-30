//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The daemon's own way to a run that saves what its checks found.
package sidecar

import (
	"context"
	"crypto/sha256"
	"runtime"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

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

// Runs move once as a scheduler's step that saves what a run found, with the program's newest entry read, asks for the
// writer's authorization for the at-th time: first before it proves the run's claim in the vault, and then before it signs.
// Answers whether it did.
func MoveWithinTemplateWriteForTest(record *SidecarRecord, at int, move func()) (moved func() bool) {
	_, _, auth := record.writer.binding()
	asked := 0
	record.Bind(nil, func() RecordAuthView {
		callers := make([]uintptr, 8)
		frames := runtime.CallersFrames(callers[:runtime.Callers(1, callers)])
		for {
			frame, more := frames.Next()
			if !more {
				return auth()
			}
			if strings.HasSuffix(frame.Function, "(*recordWriter).auth") {
				break
			}
		}
		if asker, _ := frames.Next(); !strings.HasSuffix(asker.Function, "(*ProgramScheduler).appendTemplateChecks") {
			return auth()
		}
		if record.programWriteLock.TryLock() {
			// the step has read nothing yet
			record.programWriteLock.Unlock()
			return auth()
		}
		if asked += 1; asked == at {
			move()
		}
		return auth()
	})
	return func() bool { return at <= asked }
}

// Runs the one due occurrence of schedule, which opens its delivery, runs away, asks once whether its run still stands and
// runs asked.
func AskProgramTemplateStandsForTest(ctx context.Context, scheduler *ProgramScheduler, schedule Id, away func(), asked func()) (*ProgramScheduleResult, error) {
	scheduler.runner = &Sidecar{identity: &SidecarIdentity{SidecarId: scheduler.RunnerId}, settings: &SidecarSettings{}}
	scheduler.review = func(context.Context, *HarnessCall) (*programStandingDecision, error) {
		return nil, ErrProgramStandingNotCovered
	}
	scheduler.Run = func(ctx context.Context, start *ProgramScheduledStart) error {
		delivery, err := scheduler.templateDelivery(ctx, start, &ProgramTemplateRepository{Base: "base"})
		if err != nil {
			return err
		}
		away()
		defer asked()
		return delivery.current(ctx)
	}
	return scheduler.RunDue(ctx, schedule)
}

// Runs the one due occurrence of schedule, whose work is step: prove proves as a run of the installed daemon does, before
// and after each of its steps, that the run still stands.
func ProveProgramTemplateForTest(ctx context.Context, scheduler *ProgramScheduler, schedule Id, step func(prove func() error) error) (*ProgramScheduleResult, error) {
	scheduler.runner = &Sidecar{identity: &SidecarIdentity{SidecarId: scheduler.RunnerId}}
	scheduler.review = func(context.Context, *HarnessCall) (*programStandingDecision, error) {
		return nil, ErrProgramStandingNotCovered
	}
	scheduler.Run = func(ctx context.Context, start *ProgramScheduledStart) error {
		return step(func() error { return scheduler.currentTemplate(ctx, start) })
	}
	return scheduler.RunDue(ctx, schedule)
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

// The requester's signed request for the schedule's canonical action, and the phone's approval of it, as the vault
// keeps them: what the run's findings are proved by, each time the program's history is read.
func (self *ProgramFinishWorldForTest) ScheduleApproval(t *testing.T, approvalId Id, canonical []byte) []*RecordDraft {
	t.Helper()
	terms, err := ParseProgramScheduleAction(canonical, nil)
	if err != nil {
		t.Fatal(err)
	}
	actionId := ApprovalActionId(approvalId, canonical)
	payload := sha256.Sum256(canonical)
	request, err := ParseStoredApprovalRequest(testConfigMarshal(t, &protocol.ApprovalRequest{
		ApprovalId: approvalId.Bytes(), ActionId: actionId[:], CanonicalAction: canonical, PayloadSha256: payload[:],
		Summary: programStandingTitle(terms), Risk: uint32(protocol.SidecarRisk_SIDECAR_RISK_NORMAL),
		RequesterSidecarId: self.requester.sidecarId.Bytes(), Approvers: [][]byte{self.requester.memberId.Bytes()},
		NotAfterMillis: self.clock.Now().UnixMilli() + testConfigHourMs, Version: 1,
	}))
	if err != nil {
		t.Fatal(err)
	}
	answer := testSpendDecisionBody(request.Action, approvalId, self.phone.memberId, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE,
		self.requester.sidecarId, self.Auth().Pin(), request.Request.NotAfterMillis)
	digest := request.Sha256()
	answer.RequestSha256 = digest[:]
	return []*RecordDraft{
		{Kind: RecordKindApproval, Source: RecordSourceObserved, NoSession: true, ActionId: actionId[:], StoredBody: request.Bytes},
		{Kind: RecordKindApprovalDecision, Source: RecordSourceApprover, NoSession: true, ActionId: actionId[:],
			StoredBody: testConfigMarshal(t, testSpendSignedBy(t, self.phone.sidecarId, self.phone.key, answer))},
	}
}

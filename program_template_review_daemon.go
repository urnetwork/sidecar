//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The desktop SDK uses personal control sessions for both private pages.
// Mark and resume are distinct confirmed methods. A harness may call neither.
package sidecar

import "context"

const (
	DaemonMethodProgramTemplateChecks  = "program.template.checks"
	DaemonMethodProgramTemplateReport  = "program.template.report"
	DaemonMethodProgramTemplateFinding = "program.template.finding"
	DaemonMethodProgramTemplateResume  = "program.template.resume"
)

// The session chooses the vault. The request carries no membership or runner proof.
type ProgramTemplateReviewParams struct {
	Network   string `json:"network,omitempty"`
	ProgramId *Id    `json:"program_id,omitempty"`
	// The rule a report is asked for by, "" for the one that asks something of the person.
	Rule   string                       `json:"rule,omitempty"`
	Change *ProgramTemplateCheckRequest `json:"change,omitempty"`
}

// Reject mixed read and write shapes before opening a vault or resolving
// a reporter. The existing daemon dispatcher also enforces control mode.
func programTemplateReviewMethods(underHarness func(context.Context, *DaemonCall) bool, open func(*DaemonCall, string) (*ProgramStanding, error)) []*DaemonMethod {
	var methods []*DaemonMethod
	for _, name := range []string{DaemonMethodProgramTemplateChecks, DaemonMethodProgramTemplateReport, DaemonMethodProgramTemplateFinding, DaemonMethodProgramTemplateResume} {
		methods = append(methods, &DaemonMethod{Name: name, Handler: func(ctx context.Context, call *DaemonCall) (any, error) {
			var params ProgramTemplateReviewParams
			if err := programDaemonParams(call, name, &params); err != nil {
				return nil, err
			}
			if underHarness == nil || underHarness(ctx, call) {
				return nil, ErrProgramPersonAct
			}
			edit := name == DaemonMethodProgramTemplateFinding || name == DaemonMethodProgramTemplateResume
			if edit != (params.Change != nil) || edit == (params.ProgramId != nil) || params.ProgramId != nil && *params.ProgramId == (Id{}) ||
				params.Rule != "" && (name != DaemonMethodProgramTemplateReport || !programPlainText(params.Rule, false)) {
				return nil, ErrProgramInvalid
			}
			if edit && !call.Confirmed {
				return nil, ErrProgramConfirmationRequired
			}
			service, err := open(call, params.Network)
			if err != nil {
				return nil, err
			}
			switch name {
			case DaemonMethodProgramTemplateChecks:
				return service.TemplateChecks(ctx, *params.ProgramId)
			case DaemonMethodProgramTemplateReport:
				return service.TemplateRuleReport(ctx, *params.ProgramId, params.Rule)
			case DaemonMethodProgramTemplateFinding:
				err = service.TemplateFinding(ctx, params.Change, call.Confirmed)
			case DaemonMethodProgramTemplateResume:
				err = service.ResumeTemplateCheck(ctx, params.Change, call.Confirmed)
			}
			return struct{}{}, err
		}})
	}
	return methods
}

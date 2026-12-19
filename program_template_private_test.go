//go:build !ios_extension && !sidecar_http

// Check results use the verified host, membership and local entry at once.
// The remote evidence can never authorize a mark on its own.
package sidecar

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Provide only the authenticated result fixture, never a record writer.
type templateEvidenceSource struct {
	checks *ProgramTemplateCheckEvidence
	report *ProgramTemplateReportEvidence
}

// Return a stale entry verbatim so the reader must reject it.
func (self *templateEvidenceSource) ReadTemplateChecks(ctx context.Context, scope ProgramTemplateReadScope) (*ProgramTemplateCheckEvidence, error) {
	return self.checks, ctx.Err()
}

// No model call or new grades are allowed here.
func (self *templateEvidenceSource) ReadTemplateReport(ctx context.Context, scope ProgramTemplateReadScope) (*ProgramTemplateReportEvidence, error) {
	return self.report, ctx.Err()
}

// Read and write separately require current personal authority. A tagged runner
// with sponsor access must never inherit the phone's approval capability.
func TestProgramTemplatePrivateScope(t *testing.T) {
	net := newTestEnclaveNet(t)
	sponsor := net.sponsorDevice
	vault := NewId()
	net.mustPost(sponsor, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: vault.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	runner := net.incarnation("private reader")
	net.mustPost(sponsor, bridge.SignedType_SIGNED_SIDECAR_ADMIT, net.enclaveAdmission(runner, net.member, NewId()))
	state := net.log.State()
	auth := newConfigRecordAuth(state, time.UnixMilli(state.TimeMs()))
	writer := &recordWriter{sidecarId: sponsor.sidecarId, authFunc: func() RecordAuthView { return auth }}
	store := &ProgramStore{record: &SidecarRecord{writer: writer}}
	version, _ := testTemplateHealthVersion(t)
	scope, err := store.templateReadScope(version)
	if err != nil || scope.VaultId != vault || scope.MemberId != net.member || scope.EntryId != version.EntryId {
		t.Fatal("personal read", err)
	}
	owner := programVaultScope{memberId: net.member, vaultId: vault}
	if !store.templatePersonalWrite(owner) {
		t.Fatal("fresh approval device refused")
	}
	source := &templateEvidenceSource{checks: &ProgramTemplateCheckEvidence{Scope: scope, Open: &ProgramTemplatePullStatus{Pull: "42", Ci: "pending"}}}
	host := templateVaultReview{checks: source, report: source}
	snapshot, err := host.readChecks(t.Context(), store, version)
	if err != nil || !snapshot.canEdit || snapshot.open.Pull != "42" || snapshot.health != version.health {
		t.Fatal("missing current result", err)
	}
	for _, edit := range []func(*ProgramTemplateReadScope){
		func(s *ProgramTemplateReadScope) { s.MemberId = NewId() },
		func(s *ProgramTemplateReadScope) { s.VaultId = NewId() },
		func(s *ProgramTemplateReadScope) { s.ProgramId = NewId() },
		func(s *ProgramTemplateReadScope) { s.EntryId = NewId() },
		func(s *ProgramTemplateReadScope) { s.ScheduleId = NewId() },
		func(s *ProgramTemplateReadScope) { s.Repository = "other" },
		func(s *ProgramTemplateReadScope) { s.ReleaseSha256 = "other" },
	} {
		source.checks.Scope = scope
		edit(&source.checks.Scope)
		if _, err := host.readChecks(t.Context(), store, version); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
			t.Fatal("wrong check accepted", err)
		}
	}
	if store.templatePersonalWrite(programVaultScope{memberId: NewId(), vaultId: vault}) {
		t.Fatal("member changed")
	}
	writer.sidecarId = runner.sidecarId
	if store.templatePersonalWrite(owner) {
		t.Fatal("tagged runner became an approver")
	}
	store.scheduleReader = runner.sidecarId
	if _, err := store.templateReadScope(version); err == nil {
		t.Fatal("runner released personal detail")
	}
	if store.templatePersonalWrite(owner) {
		t.Fatal("sponsor scope became a personal tap")
	}
}

// A checker cannot manufacture a mark, show a hidden action or replay a
// changed finding. Read eligibility derives from the sealed local window.
func TestProgramTemplatePrivateFinding(t *testing.T) {
	run, _ := testTemplatePausedRun(t)
	version := &ProgramVersion{health: run.health, EntryId: NewId(), Program: &Program{Id: NewId(), Kind: ProgramKindTemplate, Template: run.template}}
	scope := ProgramTemplateReadScope{ProgramId: version.Program.Id, EntryId: version.EntryId}
	rule := run.health.Rules[0]
	id := rule.Findings[4].Id
	detail := ProgramTemplateCheckDetail{Revision: rule.Revision, Findings: []ProgramTemplateFinding{
		{Id: id, Rule: "unused", Place: "main.go:1", Message: "unused", NotUseful: true, CanMark: true},
	}}
	source := &ProgramTemplateCheckEvidence{Scope: scope, Checks: map[string]ProgramTemplateCheckDetail{rule.Rule: detail}}
	request := &ProgramTemplateCheckRequest{ProgramId: scope.ProgramId, EntryId: scope.EntryId, Rule: rule.Rule, FindingId: &id}
	for _, edit := range []bool{false, true} {
		snapshot, err := source.snapshot(scope, version, edit)
		if err != nil {
			t.Fatal(err)
		}
		view, err := snapshot.view(version, run.settings.TemplateMaxByteCount)
		if err != nil || view.Rows[0].Findings[0].NotUseful || view.offers(request, false) != edit {
			t.Fatal("forged mark", err)
		}
	}
	host := &testTemplateReviewHost{version: version, snapshot: &templateCheckSnapshot{program: scope.ProgramId, entry: scope.EntryId, health: run.health, canEdit: true}}
	review := &templateReview{host: host, get: host.get, replace: host.replaceHealth, limit: run.settings.TemplateMaxByteCount}
	if err := review.change(t.Context(), request, false); !errors.Is(err, ErrProgramPersonAct) || host.written != nil {
		t.Fatal("hidden finding changed", err)
	}
}

// An old result or changed grade cannot inherit a current valid comparison.
func TestProgramTemplatePrivateEvaluation(t *testing.T) {
	plan := testTemplateEvalPlan(t, 36, false, "model")
	report, err := plan.evaluate(t.Context(), &testTemplateEvalWorker{mode: "harm"}, 6480, nil)
	if err != nil {
		t.Fatal(err)
	}
	version := &ProgramVersion{EntryId: NewId(), Program: &Program{Id: NewId(), Kind: ProgramKindTemplate, Template: &ProgramTemplate{Id: "evals"}}}
	scope := ProgramTemplateReadScope{ProgramId: version.Program.Id, EntryId: version.EntryId}
	source := &ProgramTemplateReportEvidence{Scope: scope, Preview: plan.preview, Tasks: plan.tasks, Arms: plan.arms, Report: report}
	detail, err := source.snapshot(scope)
	if err != nil {
		t.Fatal(err)
	}
	view, err := detail.view(version)
	if err != nil || view.Report.Verdict != "hurts" {
		t.Fatal("missing measured verdict", err)
	}
	report.Arms[0].TaskMeans[0] = 0
	if _, err := detail.view(version); err == nil {
		t.Fatal("edited grade accepted")
	}
	source.Scope.EntryId = NewId()
	if _, err := source.snapshot(scope); !errors.Is(err, ErrProgramStandingHistoryUnproved) {
		t.Fatal("report changed entry", err)
	}
}

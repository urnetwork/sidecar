//go:build !ios_extension && !sidecar_http && !js

// What the page of an import shows of its setup, while it runs, once it is installed and after it failed (§43.9).
package sidecar

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The setup service of one device over a fixture host, with the page's rows kept in memory as the owner keeps them.
type importSetupFixture struct {
	*importRunnerFixture
	owner *programImportOwner
	// Fails the next setup's phase of this name.
	fails error
	// Where the next setup answers nothing before its context ends: "setup" or "install".
	hangs string
	seen  []string
}

// A device with an identity, its network and the network's local store.
func newImportTestMember(t *testing.T) *Sidecar {
	t.Helper()
	member, instance, _ := newIdentityTestSidecar(t)
	networkId := member.Identity().NetworkId
	member.instance, member.networkId = instance, &networkId
	return member
}

// That service, its owner a member's device.
func newImportSetupFixture(t *testing.T) *importSetupFixture {
	t.Helper()
	member := newImportTestMember(t)
	network := member.knownNetworkId()
	return &importSetupFixture{
		importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)},
		owner: &programImportOwner{
			member: member, networkId: *network, deviceId: NewId(), scope: programVaultScope{memberId: NewId(), vaultId: NewId()},
			live: &programImportLiveRegistry{programIdControls: map[Id]*programImportControl{}},
		},
	}
}

// The owner's own rows.
func (self *importSetupFixture) followImportSetup(reference *ProgramImportReference, offer ProgramImportOffer, track *programImportSetupTrack, replaces bool) func(context.Context, *ProgramImportProgress, error) {
	return self.owner.followImportSetup(reference, offer, track, replaces)
}

// The owner's own rows.
func (self *importSetupFixture) importSetups(ctx context.Context, name string) ([]*programImportSetupView, error) {
	return self.owner.setupViews(name)
}

// The owner's own rows.
func (self *importSetupFixture) installedSetup(ctx context.Context, reference *ProgramImportReference) ([]ProgramImportLogLine, []ProgramImportUsage) {
	return self.owner.installedSetup(ctx, reference)
}

// Hands the phases this fixture, whose Setup looks at the page, in the embedded one's place.
func (self *importSetupFixture) CreateImport(ctx context.Context, action *StoredCanonicalAction, run func(context.Context, Id, *StoredCanonicalAction, ProgramImportEnclave) error) error {
	return self.importRunnerFixture.CreateImport(ctx, action, func(ctx context.Context, id Id, action *StoredCanonicalAction, _ ProgramImportEnclave) error {
		return run(ctx, id, action, self)
	})
}

// The page as another reader sees it while the phase runs.
func (self *importSetupFixture) Setup(ctx context.Context, request *ProgramImportSetup) error {
	views, err := self.owner.setupViews("")
	if err != nil || len(views) != 1 {
		self.t.Fatal(views, err)
	}
	self.seen = append(self.seen, views[0].phase)
	// a Retry's setup starts with no host looked up, as the first did
	self.lookups = nil
	if err := self.importRunnerFixture.Setup(ctx, request); err != nil {
		return err
	}
	if self.hangs == "setup" {
		<-ctx.Done()
		return ctx.Err()
	}
	return self.fails
}

// Hangs where the test says so, else installs as the runner does.
func (self *importSetupFixture) Install(ctx context.Context, request *ProgramImportInstall) error {
	if self.hangs == "install" {
		<-ctx.Done()
		return ctx.Err()
	}
	return self.importRunnerFixture.Install(ctx, request)
}

// Each phase leaves its lines, with each host the setup reached and each it tried, on the page of the installed import;
// nothing of the pack's own output is among them.
func TestProgramImportSetupLog(t *testing.T) {
	settings := DefaultProgramSettings()
	host := newImportSetupFixture(t)
	settings.ImportHost = host
	options := ProgramImportOptions{Harness: "claude", SetupHosts: []string{"registry.example"}, Items: map[string]bool{"setup": true, "plugin/hooks/hooks.json": true}}
	review, err := settings.DetectPack(t.Context(), &ProgramPackRequest{Input: "fixtures/folding", Options: options})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := settings.GetPack(t.Context(), review.Reference, review.Offer, true); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(host.seen, []string{"setup"}) {
		t.Fatalf("while it ran the page read %v", host.seen)
	}
	rows, err := settings.ShownPacks(t.Context(), "")
	if err != nil || len(rows) != 1 || rows[0].Phase != "ready" || len(rows[0].Usage) != 3 {
		t.Fatal(rows, err)
	}
	phases, text := []string{}, ""
	for _, line := range rows[0].SetupLog {
		if !slices.Contains(phases, line.Phase) {
			phases = append(phases, line.Phase)
		}
		text += line.Phase + ": " + line.Text + "\n"
	}
	if !slices.Equal(phases, []string{"fetch", "setup", "install", "snapshot"}) {
		t.Errorf("the log has %v", phases)
	}
	for _, want := range []string{
		"fetch: Fetched " + review.Reference.Fields.Source + " at " + review.Reference.Fields.Commit, "setup: Reached registry.example: 43 bytes.",
		"setup: Tried to reach other.source.example, which the review does not name. It got no address.", "setup: Ran the pack's setup, ./setup",
		"install: Ran ur install claude --gateway and placed ", "install: Sealed ", "snapshot: Sealed the installed import in your vault, SHA-256 " + rows[0].Reference.Snapshot,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the log lacks %q:\n%s", want, text)
		}
	}
	if views, err := host.owner.setupViews(""); err != nil || len(views) != 0 {
		t.Fatal("an installed import has a page of a setup", views, err)
	}
}

// A failed Get keeps its page: the phase, why, the log and Retry, which is a Get of the same review with an approval of
// its own. A setup its person declined leaves none.
func TestProgramImportSetupFailedPage(t *testing.T) {
	ctx := t.Context()
	settings := DefaultProgramSettings()
	host := newImportSetupFixture(t)
	settings.ImportHost = host
	options := ProgramImportOptions{Harness: "claude", SetupHosts: []string{"registry.example"}, Items: map[string]bool{"setup": true}}
	review, err := settings.DetectPack(ctx, &ProgramPackRequest{Input: "fixtures/folding", Options: options})
	if err != nil {
		t.Fatal(err)
	}
	name := review.Reference.Name
	host.block = "declined"
	if _, err := settings.GetPack(ctx, review.Reference, review.Offer, true); !errors.Is(err, ErrProgramImportDeclined) {
		t.Fatal(err)
	}
	if rows, err := settings.ShownPacks(ctx, ""); err != nil || len(rows) != 0 {
		t.Fatal("a declined import left a page", rows, err)
	}
	host.block, host.fails = "", fmt.Errorf("%w: said the pack", ErrHarnessWaitDeadline)
	if _, err := settings.GetPack(ctx, review.Reference, review.Offer, true); !errors.Is(err, ErrHarnessWaitDeadline) {
		t.Fatal(err)
	}
	page := func() *ProgramImportProgress {
		t.Helper()
		var shown *ProgramImportProgress
		for _, asked := range []string{"", name} {
			rows, err := settings.ShownPacks(ctx, asked)
			if err != nil || len(rows) != 1 {
				t.Fatal(rows, err)
			}
			shown = rows[0]
		}
		return shown
	}
	failed := page()
	if failed.Phase != "failed" || failed.Reference.Enclave != "" || failed.Reference.Snapshot != "" || failed.Live == nil || failed.Live.SetupStep != "setup" ||
		failed.Live.Log != "The approved setup did not finish. It ran past its 20 minutes." || failed.Live.Talk || len(failed.Live.Actions) != 1 ||
		failed.Live.Actions[0].Action != "retry" || len(failed.Usage) != 3 || !slices.ContainsFunc(failed.SetupLog, func(line ProgramImportLogLine) bool {
		return strings.Contains(line.Text, "Tried to reach other.source.example")
	}) {
		t.Fatalf("%+v %+v", failed, failed.Live)
	}
	if _, err := settings.InstalledPacks(ctx, name); !errors.Is(err, ErrProgramNotFound) {
		t.Fatal("a failed setup reads as an installed import", err)
	}
	retry := &ProgramPackControl{Input: name, Action: "retry", Review: failed.Live.Actions[0].Review}
	approvals := len(host.broker)
	stale := *retry
	stale.Review[0] ^= 1
	if _, err := settings.ControlPack(ctx, &stale, true); !errors.Is(err, ErrProgramImportChanged) || len(host.broker) != approvals {
		t.Fatal("a Retry of another page", err)
	}
	// it fails again, and the page's Retry is a new one
	if _, err := settings.ControlPack(ctx, retry, true); !errors.Is(err, ErrHarnessWaitDeadline) || len(host.broker) != approvals+1 {
		t.Fatal("a Retry asked for no approval", err)
	}
	if again := page(); again.Live.Actions[0].Review == retry.Review {
		t.Fatal("one Retry would run twice")
	}
	host.fails = nil
	latest := page()
	// the fixture has no live view, so the Retry's own answer is that; the import is installed all the same
	if _, err := settings.ControlPack(ctx, &ProgramPackControl{Input: name, Action: "retry", Review: latest.Live.Actions[0].Review}, true); !errors.Is(err, ErrProgramImportUnavailable) {
		t.Fatal(err)
	}
	if installed := page(); installed.Phase != "ready" || installed.Reference.Enclave == "" || len(installed.SetupLog) == 0 {
		t.Fatalf("%+v", installed)
	}
}

// A setup whose four phases passed is not an installed import before its signed record is written, so its page stays at the
// last of them and never says ready.
func TestProgramImportSetupUnrecorded(t *testing.T) {
	host := newImportSetupFixture(t)
	program, _ := testProgramImportDefinition(t)
	progress := &ProgramImportProgress{track: &programImportSetupTrack{}}
	ended := host.owner.followImportSetup(program.Import, ProgramImportOffer{}, progress.track, false)
	for _, phase := range []string{"fetch", "setup", "install", "snapshot", "ready"} {
		progress.enter(phase)
		want := phase
		if phase == "ready" {
			want = "snapshot"
		}
		views, err := host.owner.setupViews(program.Import.Name)
		if err != nil || len(views) != 1 {
			t.Fatal(views, err)
		}
		if row, err := views[0].row(); err != nil || row.Phase != want || row.Live.SetupStep != want {
			t.Fatalf("in phase %s the page reads %+v, %v", phase, row, err)
		}
	}
	ended(t.Context(), progress, errors.New("the record was refused"))
	if views, err := host.owner.setupViews(program.Import.Name); err != nil || len(views) != 1 || views[0].phase != "failed" || views[0].failure != "install" {
		t.Fatal(views, err)
	}
}

// The kept setups are this person's on this device, the newest ones, and not for ever.
func TestProgramImportSetupRecords(t *testing.T) {
	host := newImportSetupFixture(t)
	owner := host.owner
	program, _ := testProgramImportDefinition(t)
	limits := DefaultProgramImportSetupSettings()
	now := owner.importClock().Now()
	keep := func(name string, end time.Time) {
		t.Helper()
		reference := program.Import.clone()
		reference.Name = name
		if err := owner.keepSetup(&programImportSetupRecord{
			Revision: NewId(), NetworkId: owner.networkId, DeviceId: owner.deviceId, VaultId: owner.scope.vaultId, Reference: reference, Failure: "setup", EndMillis: end.UnixMilli(),
		}); err != nil {
			t.Fatal(err)
		}
	}
	keep("late", now.Add(-limits.RecordTimeout-time.Minute))
	if views, err := owner.setupViews(""); err != nil || len(views) != 0 {
		t.Fatal("a page past its time", views, err)
	}
	for i := range limits.RecordMaxCount + 2 {
		keep(fmt.Sprintf("pack-%d", i), now.Add(time.Duration(i-limits.RecordMaxCount-2)*time.Second))
	}
	views, err := owner.setupViews("")
	if err != nil || len(views) != limits.RecordMaxCount || views[0].reference.Name != "pack-2" {
		t.Fatal(len(views), err)
	}
	if views, err := owner.setupViews("pack-5"); err != nil || len(views) != 1 || views[0].phase != "failed" {
		t.Fatal(views, err)
	}
	stranger := *owner
	stranger.scope.vaultId = NewId()
	if views, err := stranger.setupViews(""); err != nil || len(views) != 0 {
		t.Fatal("another vault's setups", views, err)
	}
	// a replacement that failed leaves the installed import's log and no page
	installed := program.Import.clone()
	track := &programImportSetupTrack{}
	track.enter("install")
	track.note("Installed.")
	owner.followImportSetup(installed, ProgramImportOffer{}, track, false)(t.Context(), &ProgramImportProgress{Reference: installed}, nil)
	owner.followImportSetup(installed, ProgramImportOffer{}, track, true)(t.Context(), nil, ErrProgramImportChanged)
	if log, _ := owner.installedSetup(t.Context(), installed); len(log) != 1 || log[0].Text != "Installed." {
		t.Fatal(log)
	}
	if views, err := owner.setupViews(installed.Name); err != nil || len(views) != 0 {
		t.Fatal("a failed update has a page of its own", views, err)
	}
	other := installed.clone()
	other.Snapshot = strings.Repeat("e", 64)
	if log, _ := owner.installedSetup(t.Context(), other); log != nil {
		t.Fatal("another snapshot's log", log)
	}
}

// A setup's four phases have one limit together (K-122), and the page of one that reached it names the phase it was in
// and the limit: the device's own stop is another thing. The limit is the values' own, and 20 minutes for an import that was
// signed before its values had one.
func TestProgramImportSetupPastItsLimit(t *testing.T) {
	for _, sample := range []struct {
		phase   string
		chosen  uint32
		before  bool
		minutes uint32
	}{
		{phase: "setup", minutes: 20}, {phase: "install", minutes: 20}, {phase: "setup", before: true, minutes: 20},
		{phase: "setup", chosen: 45, minutes: 45}, {phase: "install", chosen: 60, minutes: 60},
	} {
		phase, limit := sample.phase, time.Duration(sample.minutes)*time.Minute
		synctest.Test(t, func(t *testing.T) {
			settings, host := DefaultProgramSettings(), newImportSetupFixture(t)
			settings.ImportHost, host.hangs = host, phase
			options := ProgramImportOptions{Harness: "claude", SetupHosts: []string{"registry.example"}, Items: map[string]bool{"setup": true}, SetupMinutes: sample.chosen}
			review, err := settings.DetectPack(t.Context(), &ProgramPackRequest{Input: "fixtures/folding", Options: options})
			if err != nil || review.Reference.Fields.SetupMinutes != sample.minutes {
				t.Fatal(review, err)
			}
			if sample.before {
				review.Reference.Fields.SetupMinutes = 0
			}
			began := time.Now()
			if _, err := settings.GetPack(t.Context(), review.Reference, review.Offer, true); !errors.Is(err, ErrHarnessWaitDeadline) || time.Since(began) != limit {
				t.Fatalf("a setup that hangs in %s ends after %v: %v", phase, time.Since(began), err)
			}
			rows, err := settings.ShownPacks(t.Context(), "")
			if err != nil || len(rows) != 1 || rows[0].Phase != "failed" || rows[0].Live == nil || rows[0].Live.SetupStep != phase || !strings.HasSuffix(rows[0].Live.Log, fmt.Sprintf(" It ran past its %d minutes.", sample.minutes)) {
				t.Fatalf("its page after a hang in %s: %+v, %v", phase, rows, err)
			}
		})
	}
}

// Every failure's page has a step, a sentence, and no word of a program's or a host's.
func TestProgramImportSetupFailures(t *testing.T) {
	said := errors.New("said by the pack")
	for _, sample := range []struct {
		step    string
		err     error
		minutes uint32
		code    string
		why     string
	}{
		{step: "start", err: said, code: "start", why: ""}, {step: "fetch", err: ErrProgramImportChanged, code: "source", why: ErrProgramImportChanged.Error()}, {step: "fetch", err: said, code: "source", why: ""},
		{step: "setup", err: errors.Join(ErrProgramImportSetupFailed, said), code: "setup", why: ""}, {step: "install", err: ErrProgramImportNoDriver, code: "install", why: "This enclave's release cannot run an import's harness."},
		{step: "snapshot", err: ErrProgramImportSnapshotSize, code: "snapshot", why: "The installed import is too large to keep."}, {step: "ready", err: said, code: "install", why: ""},
		{step: "fetch", err: &harnessCutWork{work: context.Canceled, wait: ErrHarnessWaitDeadline}, code: "source", why: "It ran past its 20 minutes."},
		{step: "snapshot", err: &harnessCutWork{work: context.Canceled, wait: ErrHarnessWaitDeadline}, minutes: 45, code: "snapshot", why: "It ran past its 45 minutes."},
		{step: "install", err: &harnessCutWork{work: context.Canceled, wait: errHarnessWaitRunLimit}, code: "install", why: "This device ended it."},
		{step: "install", err: context.DeadlineExceeded, code: "install", why: ""},
		{step: "ready", err: ErrProgramImportBudget, code: "install", why: "The import has reached its monthly budget."},
		{step: "ready", err: ErrProgramImportBudgetHeld, code: "install", why: "A call that is still under way holds what is left of the import's monthly budget."},
		{step: "ready", err: ErrProgramImportBudgetOther, code: "install", why: "Another budget that the import's calls count against has no room left."},
	} {
		code, why := importSetupFailure(&ProgramImportReference{Fields: &protocol.ImportFields{SetupMinutes: sample.minutes}}, sample.step, sample.err)
		if step, sentence := importFailure(code); code != sample.code || why != sample.why || step == "" || sentence == "" || strings.Contains(why, "said") {
			t.Errorf("%s with %v: %s %q %s %q", sample.step, sample.err, code, why, step, sentence)
		}
	}
}

//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Where the check stands on a device (safety_check.go), said before it is turned on: what keeps it from running here, its
// files missing, coming, stopped, here or refused, and the person's word that brings them.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// The component as every compute Sidecar registers it.
func testSafetyRegistration() *sidecarComputeRegistration {
	return newSidecarComputeRegistration(safetyComponentName, newSafetyComponent, func(component *SafetyComponent) { component.Close() })
}

// Gives core's record the members and vaults of state, as a network's follower does, so that the component knows whose
// device it runs on. The component ends with the test.
func bindTestSafetyVault(t *testing.T, core *Sidecar, state *ConfigState) {
	t.Helper()
	record, err := core.Record()
	if err != nil {
		t.Fatal(err)
	}
	record.Bind(nil, func() RecordAuthView { return newConfigRecordAuth(state, time.UnixMilli(state.timeMs)) })
	component, err := core.Safety()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(component.Close)
}

// An owner's own device, whose network's signed state says that it may approve for them: what the check asks first.
func newTestSafetyCheckSidecar(t *testing.T) *Sidecar {
	t.Helper()
	registerTestConfigAclCompiler(t)
	core := newTestMemberConfigCore(t, `{"version":1}`, RealClock{}, testSafetyRegistration()).core
	core.configFollower.Store(core.MemberReplica().follower)
	bindTestSafetyVault(t, core, core.ConfigFollower().VerifiedState())
	return core
}

// A phone's store over manifest, with nothing on disk.
func newTestSafetyPhoneStore(t *testing.T, host *testSafetyReleaseHost, manifest *SafetyManifest) *SafetyModelStore {
	t.Helper()
	return newTestSafetyStore(t, host, manifest, "ios/arm64", InferDeviceClassPhone, t.TempDir())
}

// The files come on the person's word whatever their mode is, are counted, and make the check ready; one that ended
// without them says why, and the next word takes it up again.
func TestSafetyCheckComesOnThePersonsWord(t *testing.T) {
	sidecar := newTestSafetyCheckSidecar(t)
	component, err := sidecar.Safety()
	if err != nil {
		t.Fatal(err)
	}
	component.wantsFetch = func(ctx context.Context) bool { return false }
	host := newTestSafetyReleaseHost(t)
	manifest := testSafetyStoreManifest(t, host, "linux/amd64", true)
	expect := func(when string, state SafetyCheckStateId, reason SafetyCheckReason) *SafetyCheck {
		t.Helper()
		check, err := sidecar.SafetyCheck(t.Context())
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if check.State != state || check.Reason != reason {
			t.Fatalf("%s: %+v, want %s %s", when, check, state, reason)
		}
		return check
	}
	expect("with no runtime", SafetyCheckNone, SafetyCheckReasonDevice)
	scorer := &testSafetyScriptedScorer{}
	component.SetRuntime(scorer, newTestSafetyPhoneStore(t, host, manifest))
	check := expect("before the files", SafetyCheckNeeded, "")
	if check.ByteCount <= 0 || check.DoneByteCount != 0 || check.Publisher != "Test" || check.License != "MIT" || check.Model == "" {
		t.Fatalf("the check before its files: %+v", check)
	}
	if len(host.taken()) != 0 {
		t.Fatal("reading the check asked the api")
	}

	host.set(func() { host.corrupt[manifest.Confusables.Name] = true })
	if err := sidecar.GetSafetyCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	component.fetches.Wait()
	check = expect("after a file off its pin", SafetyCheckFailed, SafetyCheckReasonChanged)
	if check.DoneByteCount <= 0 || check.ByteCount <= check.DoneByteCount {
		t.Fatalf("what came before the fault is not counted: %+v", check)
	}
	host.set(func() { delete(host.corrupt, manifest.Confusables.Name) })
	if err := sidecar.GetSafetyCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	component.fetches.Wait()
	if check = expect("once they are here", SafetyCheckReady, ""); check.DoneByteCount != check.ByteCount {
		t.Fatalf("%+v", check)
	}
	host.taken()
	if err := sidecar.GetSafetyCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	component.fetches.Wait()
	if requests := host.taken(); len(requests) != 0 {
		t.Fatalf("files that are here were asked for: %q", requests)
	}
}

// Stopping the download is no failure, keeps what came, and nothing takes it up again but the person's word.
func TestSafetyCheckStops(t *testing.T) {
	sidecar := newTestSafetyCheckSidecar(t)
	component, err := sidecar.Safety()
	if err != nil {
		t.Fatal(err)
	}
	component.settings.FetchRetryInterval, component.settings.FetchLookInterval = 0, 0
	component.wantsFetch = func(ctx context.Context) bool { return true }
	host := newTestSafetyReleaseHost(t)
	component.SetRuntime(&testSafetyScriptedScorer{}, newTestSafetyPhoneStore(t, host, testSafetyStoreManifest(t, host, "linux/amd64", true)))
	// the api answers nothing while it is held
	release := make(chan struct{})
	host.set(func() { host.hold = release })
	if err := sidecar.GetSafetyCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	check, err := sidecar.SafetyCheck(t.Context())
	if err != nil || check.State != SafetyCheckGetting {
		t.Fatalf("while it comes: %+v, %v", check, err)
	}
	if err := sidecar.CancelSafetyCheck(); err != nil {
		t.Fatal(err)
	}
	host.set(func() { host.hold = nil })
	close(release)
	component.fetches.Wait()
	if check, err = sidecar.SafetyCheck(t.Context()); err != nil || check.State != SafetyCheckNeeded {
		t.Fatalf("once stopped: %+v, %v", check, err)
	}
	host.taken()
	component.fetchForRun()
	component.fetches.Wait()
	if requests := host.taken(); len(requests) != 0 {
		t.Fatalf("a run took up what the person stopped: %q", requests)
	}
	if err := sidecar.GetSafetyCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	component.fetches.Wait()
	if check, err = sidecar.SafetyCheck(t.Context()); err != nil || check.State != SafetyCheckReady {
		t.Fatalf("on the person's next word: %+v, %v", check, err)
	}
}

// What keeps the check from running here, each with its reason: too little memory, a release with its switch off, a
// build that pins none; and a model that doesn't start, which is tried again on the person's word.
func TestSafetyCheckSaysWhyItCannotRun(t *testing.T) {
	sidecar := newTestSafetyCheckSidecar(t)
	component, err := sidecar.Safety()
	if err != nil {
		t.Fatal(err)
	}
	host := newTestSafetyReleaseHost(t)
	small := testSafetyStoreManifest(t, host, "linux/amd64", true)
	for _, model := range small.Models {
		model.MemoryMinByteCount = 1 << 50
	}
	for _, c := range []struct {
		name     string
		manifest *SafetyManifest
		reason   SafetyCheckReason
	}{
		{name: "too little memory", manifest: small, reason: SafetyCheckReasonMemory},
		{name: "the switch off", manifest: testSafetyStoreManifest(t, host, "linux/amd64", false), reason: SafetyCheckReasonOff},
		{name: "nothing pinned", manifest: &SafetyManifest{Version: safetyManifestVersion}, reason: SafetyCheckReasonDevice},
	} {
		component.SetRuntime(&testSafetyScriptedScorer{}, newTestSafetyPhoneStore(t, host, c.manifest))
		check, err := sidecar.SafetyCheck(t.Context())
		if err != nil || check.State != SafetyCheckNone || check.Reason != c.reason {
			t.Errorf("%s: %+v, %v", c.name, check, err)
		}
		if err := sidecar.GetSafetyCheck(t.Context()); err != nil {
			t.Fatal(err)
		}
		component.fetches.Wait()
		if requests := host.taken(); len(requests) != 0 {
			t.Errorf("%s: fetched %q", c.name, requests)
		}
	}

	scorer := &testSafetyScriptedScorer{loadErr: errors.New("no such instruction")}
	component.SetRuntime(scorer, newTestSafetyFetchedStore(t))
	if _, err := component.Scoring(t.Context()); !errors.Is(err, ErrSafetyUnavailable) {
		t.Fatalf("a model that doesn't start: %v", err)
	}
	check, err := sidecar.SafetyCheck(t.Context())
	if err != nil || check.State != SafetyCheckFailed || check.Reason != SafetyCheckReasonEngine {
		t.Fatalf("a model that doesn't start: %+v, %v", check, err)
	}
	scorer.loadErr = nil
	if err := sidecar.GetSafetyCheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := component.Scoring(t.Context()); err != nil {
		t.Fatal(err)
	}
	if check, err = sidecar.SafetyCheck(t.Context()); err != nil || check.State != SafetyCheckReady {
		t.Fatalf("once it starts: %+v, %v", check, err)
	}
}

// The person's mark stands against the run for good, and against its place until they approve such a request themselves
// after it; against no other place or kind, and a mark that doesn't read asks.
func TestSafetyMarksStandAgainstTheRunAndThePlace(t *testing.T) {
	reader := &testSafetyVaultReader{logId: NewId()}
	vault := &SafetyVault{Reader: reader, LogId: reader.logId, MemberId: NewId()}
	runId := NewId()
	_, stored, request := testSafetyFetchRequest(t, "docs.example")
	place := SafetyPlaceOf(request.Action.Action)
	if place == "" {
		t.Fatal("a composed URL has no place")
	}
	approved := testSafetyDecision(t, request, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE)
	settings := &SafetyApprovalSettings{memberId: vault.MemberId, marks: []*SafetyMark{
		{ApprovalId: NewId(), RunId: &runId, Kind: SidecarActionFetchUnlistedUrl, Place: place, TimeMillis: 2000},
	}}
	marks, err := NewSafetyMarks(func(ctx context.Context) (*SafetyApprovalSettings, error) { return settings, nil },
		func() (*SafetyVault, error) { return vault, nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	expect := func(when string, run Id, kind SidecarActionKind, place string, wantRun bool, wantPlace bool) {
		t.Helper()
		gotRun, gotPlace, err := marks.Marked(t.Context(), vault.MemberId, run, kind, place)
		if err != nil || gotRun != wantRun || gotPlace != wantPlace {
			t.Errorf("%s: %t, %t, %v, want %t, %t", when, gotRun, gotPlace, err, wantRun, wantPlace)
		}
	}
	other := NewId()
	expect("the run, elsewhere", runId, SidecarActionFetchUnlistedUrl, "elsewhere.example", true, false)
	expect("another run, the same place", other, SidecarActionFetchUnlistedUrl, place, false, true)
	expect("another kind", other, SidecarActionServiceWrite, place, false, false)
	expect("no place", other, SidecarActionFetchUnlistedUrl, "", false, false)

	// the person's approval before the mark lifts nothing, and a check's own never does
	reader.add(RecordKindApproval, 900, true, stored)
	reader.add(RecordKindApprovalDecision, 1000, true, approved)
	reader.add(RecordKindApprovalDecision, 3000, true, testSafetyAutoDecision(t, request, NewId(), vault.MemberId, make([]byte, 32)))
	expect("approved before it", other, SidecarActionFetchUnlistedUrl, place, false, true)
	reader.add(RecordKindApprovalDecision, 4000, true, approved)
	expect("approved by the person since", other, SidecarActionFetchUnlistedUrl, place, false, false)
	expect("that run", runId, SidecarActionFetchUnlistedUrl, place, true, false)

	if _, _, err := marks.Marked(t.Context(), NewId(), other, SidecarActionFetchUnlistedUrl, place); err == nil {
		t.Error("another member's marks answered")
	}
	// one that stands for all: every place, of every kind, until the person approved it themselves since
	settings.marks = []*SafetyMark{{All: true, TimeMillis: 5000}}
	expect("all", other, SidecarActionFetchUnlistedUrl, place, false, true)
	expect("all, of an act that names no place", other, SidecarActionServiceWrite, "", false, true)
	reader.add(RecordKindApprovalDecision, 6000, true, approved)
	expect("all, where the person approved since", other, SidecarActionFetchUnlistedUrl, place, false, false)
	expect("all, elsewhere", other, SidecarActionFetchUnlistedUrl, "elsewhere.example", false, true)
	settings.marksErr = errSafetyMarksUnread
	if _, _, err := marks.Marked(t.Context(), vault.MemberId, other, SidecarActionFetchUnlistedUrl, place); !errors.Is(err, errSafetyMarksUnread) {
		t.Errorf("marks that don't read answered: %v", err)
	}
}

// A run or a place the person marked is asked, as are marks that don't read, whatever the check would say.
func TestSafetyAutoAsksWhereTheMarksStand(t *testing.T) {
	for _, c := range []struct {
		name   string
		marks  testSafetyMarks
		reason SafetyReason
	}{
		{name: "none", reason: SafetyReasonClean},
		{name: "the run", marks: testSafetyMarks{run: true}, reason: SafetyReasonMarked},
		{name: "the place", marks: testSafetyMarks{at: true}, reason: SafetyReasonMarked},
		{name: "unread", marks: testSafetyMarks{err: errors.New("unread")}, reason: SafetyReasonUnavailable},
	} {
		env := newTestSafetyAutoEnv(t, DefaultSafetySettings())
		env.sources.Marks = &c.marks
		verdict := env.decide()
		if verdict.Reason != c.reason || (verdict.Verdict == SafetyVerdictAllow) != (c.reason == SafetyReasonClean) {
			t.Errorf("%s: %+v, want %d", c.name, verdict, c.reason)
		}
	}
}

// Only an act that a check approved takes a mark; its run and its place come from the request in the record.
func TestSafetyMarkOfAnAutomaticApproval(t *testing.T) {
	reader := &testSafetyVaultReader{logId: NewId()}
	vault := &SafetyVault{Reader: reader, LogId: reader.logId, MemberId: NewId()}
	autoId, autoStored, auto := testSafetyFetchRequest(t, "docs.example")
	personId, personStored, person := testSafetyFetchRequest(t, "person.example")
	reader.add(RecordKindApproval, 1000, true, autoStored)
	reader.add(RecordKindApprovalDecision, 1001, true, testSafetyAutoDecision(t, auto, NewId(), vault.MemberId, make([]byte, 32)))
	reader.add(RecordKindApproval, 2000, true, personStored)
	reader.add(RecordKindApprovalDecision, 2001, true, testSafetyDecision(t, person, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
	mark, err := safetyMarkOf(vault, autoId, 3000)
	if err != nil || mark.ApprovalId != autoId || mark.Place != SafetyPlaceOf(auto.Action.Action) || mark.TimeMillis != 3000 {
		t.Fatalf("%+v, %v", mark, err)
	}
	for _, id := range []Id{personId, NewId()} {
		if _, err := safetyMarkOf(vault, id, 3000); !errors.Is(err, ErrSafetyMarkUnknown) {
			t.Errorf("%s took a mark: %v", id, err)
		}
	}
}

// What the check left to the person stands beside what it approved, with the reasons its card gives, once, and not where
// the check wasn't on.
func TestSafetyHistoryHoldsWhatTheCheckLeftToThePerson(t *testing.T) {
	reader := &testSafetyVaultReader{logId: NewId()}
	vault := &SafetyVault{Reader: reader, LogId: reader.logId, MemberId: NewId()}
	askedId, askedStored, asked := testSafetyFetchRequest(t, "docs.example")
	reader.add(RecordKindApproval, 1000, true, askedStored)
	reader.add(RecordKindAutoVerdict, 1001, true, testSafetyVerdictBody(t, asked, 2, uint32(SafetyReasonUnavailable), 1))
	reader.add(RecordKindAutoVerdict, 1005, true, testSafetyVerdictBody(t, asked, 2, uint32(SafetyReasonInjection), 1))
	reader.add(RecordKindApprovalDecision, 1009, true, testSafetyDecision(t, asked, protocol.ApprovalChannel_APPROVAL_CHANNEL_DEVICE, protocol.ApprovalVerdict_APPROVAL_VERDICT_APPROVE))
	_, offStored, off := testSafetyFetchRequest(t, "off.example")
	reader.add(RecordKindApproval, 2000, true, offStored)
	reader.add(RecordKindAutoVerdict, 2001, true, testSafetyVerdictBody(t, off, 2, uint32(SafetyReasonNotAcknowledged)))
	autoId, autoStored, auto := testSafetyFetchRequest(t, "news.example")
	reader.add(RecordKindApproval, 3000, true, autoStored)
	reader.add(RecordKindApprovalDecision, 3002, true, testSafetyAutoDecision(t, auto, NewId(), vault.MemberId, make([]byte, 32)))

	history, err := ReadSafetyHistory(t.Context(), vault, nil, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(history.Items) != 2 || history.Items[0].ApprovalId != autoId || history.Items[0].Asked || history.Items[0].Place != "news.example" {
		t.Fatalf("%d items, the first %+v", len(history.Items), history.Items[0])
	}
	item := history.Items[1]
	if item.ApprovalId != askedId || !item.Asked || item.TimeMillis != 1005 || item.Kind != "fetch_unlisted_url" || item.Place != "docs.example" ||
		len(item.Notes) != 1 || item.Notes[0].Id != safetyReasonNotes[uint32(SafetyReasonInjection)] || len(item.Inputs) != 2 {
		t.Fatalf("the request it left to the person: %+v", item)
	}
	if later, err := ReadSafetyHistory(t.Context(), vault, &SafetyHistoryArgs{SinceMillis: 1006}, "", nil); err != nil || len(later.Items) != 1 {
		t.Fatalf("since its time: %+v, %v", later, err)
	}
	if count := safetyAskedCount(vault, Id{}, 1000); count != 1 {
		t.Errorf("%d requests were left to the person, want 1", count)
	}
	if count := safetyAskedCount(vault, NewId(), 1000); count != 0 {
		t.Errorf("another device's check counts %d", count)
	}
}

// Past the most a config holds, nothing the person said is lost: a mark goes only where a newer one says all it does, of
// its place and its run, and else the oldest become one that stands for all, as new as the newest of them.
func TestSafetyMarksNeverGetLooser(t *testing.T) {
	runs := []Id{NewId(), NewId()}
	at := func(millis int64, runId *Id, place string) *SafetyMark {
		return &SafetyMark{ApprovalId: NewId(), RunId: runId, Kind: SidecarActionFetchUnlistedUrl, Place: place, TimeMillis: millis}
	}
	covered := []*SafetyMark{at(1, &runs[0], "a.example"), at(2, nil, "b.example"), at(3, &runs[0], "a.example")}
	if bound := boundSafetyMarks(covered, 2); !slices.Equal(bound, covered[1:]) {
		t.Errorf("one covered by a newer one: %+v", bound)
	}
	// the same place in another run covers nothing, since the first run would be free again
	marks := []*SafetyMark{at(1, &runs[0], "a.example"), at(2, &runs[1], "a.example"), at(3, nil, "c.example")}
	bound := boundSafetyMarks(marks, 2)
	if len(bound) != 2 || !bound[0].All || bound[0].TimeMillis != 2 || bound[1] != marks[2] {
		t.Fatalf("with no room: %+v", bound)
	}
	last := at(4, &runs[1], "d.example")
	bound = boundSafetyMarks(append(bound, last), 2)
	if len(bound) != 2 || !bound[0].All || bound[0].TimeMillis != 3 || bound[1] != last {
		t.Fatalf("with one for all already: %+v", bound)
	}
	for _, each := range append(marks, last) {
		if !slices.ContainsFunc(bound, func(held *SafetyMark) bool {
			return held.fits(each.Kind, each.Place) && each.TimeMillis <= held.TimeMillis
		}) {
			t.Errorf("nothing stands for %+v", each)
		}
	}
}

// Past the most a config holds, a mark goes that a newer one covers; one act has one mark.
func TestSafetyMarkChangeKeepsWhatStands(t *testing.T) {
	config := &MemberHarnessConfigRead{}
	ids := []Id{NewId(), NewId(), NewId(), NewId()}
	places := []string{"a.example", "b.example", "b.example", "c.example"}
	for i, id := range ids {
		mark := &SafetyMark{ApprovalId: id, Kind: SidecarActionFetchUnlistedUrl, Place: places[i], TimeMillis: int64(i + 1)}
		for range 2 {
			edits, err := safetyMarkChange(mark, 3)(config)
			if err != nil {
				t.Fatal(err)
			}
			for _, edit := range edits {
				data := []byte(`{"version":1,"auto_marks":` + string(edit.Value) + `}`)
				object, err := parseHarnessJsonObject(data, 0, len(data))
				if err != nil {
					t.Fatal(err)
				}
				config = &MemberHarnessConfigRead{data: data, object: object}
			}
		}
	}
	marks, err := readSafetyMarks(config)
	if err != nil || len(marks) != 3 || marks[0].ApprovalId != ids[0] || marks[1].ApprovalId != ids[2] || marks[2].ApprovalId != ids[3] {
		t.Fatalf("%+v, %v", marks, err)
	}
}

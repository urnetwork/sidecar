//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// What a removed phone wrote of a schedule, a share, a program, an approval, a retention policy, a run or a thread, on
// the device that had read it before and on one that starts after (record_unchecked.go). On the second the phone's word
// may stop a thing and never starts one, it stops that thing alone, and the person's own act starts it again.

package sidecar_test

import (
	"crypto/sha256"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Removes the phone before its entries' states fall out of what a start keeps. The laptop read the vault to its head
// before that and starts again; the fresh device reads it for the first time.
func (self *testRecordPastWorld) removePhone() {
	self.t.Helper()
	self.synced(self.laptop)
	self.network.Revoke(self.laptop.sidecarId, self.phone.sidecarId, 0)
	self.network.SaveConfig()
	self.network.SaveConfig()
	self.laptop.auth, self.fresh.auth = self.network.Started, self.network.Started
}

// Sends what record holds and lets a second pass.
func (self *testRecordPastWorld) flush(record *sidecar.SidecarRecord) {
	self.t.Helper()
	if err := record.Flush(self.t.Context()); err != nil {
		self.t.Fatal(err)
	}
	self.clock.Advance(time.Second)
}

// Each schedule device lists, by its program, as its state and the device that stops it.
func (self *testRecordPastWorld) scheduleStates(device *testRecordDevice) map[sidecar.Id]string {
	self.t.Helper()
	return self.sheetStates(newTestStandingDevice(self.t, self.testRecordWorld, device), nil)
}

func (self *testRecordPastWorld) sheetStates(standing *testStandingWorld, program *sidecar.Program) map[sidecar.Id]string {
	self.t.Helper()
	if standing.program = program; program == nil {
		standing.program = testVaultProgram()
	}
	// the network's other devices, the removed phone as removed
	others := []*bridge.SidecarRow{}
	for _, device := range []*testRecordDevice{self.laptop, self.phone, self.helper, self.fresh} {
		if device != standing.device {
			others = append(others, self.network.DeviceRow(device.sidecarId))
		}
	}
	sheet, _, _ := testScheduleSheetOf(standing, others...)
	rows, err := sheet.List(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	states := map[sidecar.Id]string{}
	for _, row := range rows {
		states[row.ProgramId] = row.State + " " + row.UncheckedDevice
		if row.State != "active" && !row.NextRun.IsZero() {
			self.t.Errorf("a schedule that is %s has a next run", row.State)
		}
		if row.State == "paused" && row.WaitsOn != "approval" {
			self.t.Errorf("a paused schedule waits on %q", row.WaitsOn)
		}
	}
	return states
}

func testScheduleStates(t *testing.T, label string, got map[sidecar.Id]string, want map[sidecar.Id]string) {
	t.Helper()
	for id, state := range want {
		if got[id] != state {
			t.Errorf("%s: the schedule is %q, not %q", label, got[id], state)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%s: %d schedules, not %d", label, len(got), len(want))
	}
}

// The laptop schedules two programs and the phone turns one off. The new device lists that one as off because of the
// phone, and the other runs on. The person's new approval there turns it on for every device.
func TestProgramScheduleARemovedPhoneTurnedOffStaysOff(t *testing.T) {
	world := newTestRecordPastWorld(t)
	stopped := newTestStandingDevice(t, world.testRecordWorld, world.laptop)
	stopped.create()
	stopped.approve(stopped.review(stopped.request()))
	other := newTestStandingDevice(t, world.testRecordWorld, world.laptop)
	other.create()
	other.approve(other.review(other.request()))
	world.flush(other.record)
	phone := newTestStandingDevice(t, world.testRecordWorld, world.phone)
	phone.program = stopped.program
	sheet, _, _ := testScheduleSheetOf(phone)
	if _, err := sheet.Unschedule(t.Context(), stopped.program.Id); err != nil {
		t.Fatal(err)
	}
	world.flush(phone.record)
	world.removePhone()

	testScheduleStates(t, "the laptop, which read it", world.scheduleStates(world.laptop),
		map[sidecar.Id]string{stopped.program.Id: "off ", other.program.Id: "active "})
	unchecked := "off_unchecked " + world.phone.sidecarId.String()
	testScheduleStates(t, "the new device", world.scheduleStates(world.fresh),
		map[sidecar.Id]string{stopped.program.Id: unchecked, other.program.Id: "active "})
	fresh := newTestStandingDevice(t, world.testRecordWorld, world.fresh)
	fresh.program = stopped.program
	if schedules, err := sidecar.ProgramSchedulesActiveForTest(t.Context(), fresh.record, fresh.store); err != nil ||
		!slices.Equal(schedules, []sidecar.Id{other.program.Id}) {
		t.Errorf("the new device's scheduler runs %v, %v", schedules, err)
	}

	fresh.approve(fresh.review(fresh.request()))
	world.flush(fresh.record)
	want := map[sidecar.Id]string{stopped.program.Id: "active ", other.program.Id: "active "}
	testScheduleStates(t, "the new device once approved again", world.scheduleStates(world.fresh), want)
	testScheduleStates(t, "the laptop then", world.scheduleStates(world.laptop), want)
}

// The phone schedules the laptop's program, and turns on again a schedule the laptop had turned off. Where nobody checked
// it neither runs, and both say why. The device that read them runs those that the laptop is to run, and lists those that
// the phone was to run as waiting for the person's approval.
func TestProgramScheduleARemovedPhoneTurnedOnStartsNothing(t *testing.T) {
	for _, onLaptop := range []bool{true, false} {
		t.Logf("on the laptop %t", onLaptop)
		world := newTestRecordPastWorld(t)
		laptop := newTestStandingDevice(t, world.testRecordWorld, world.laptop)
		laptop.create()
		offed := newTestStandingDevice(t, world.testRecordWorld, world.laptop)
		offed.create()
		offed.approve(offed.review(offed.request()))
		sheet, _, _ := testScheduleSheetOf(offed)
		if _, err := sheet.Unschedule(t.Context(), offed.program.Id); err != nil {
			t.Fatal(err)
		}
		world.flush(offed.record)
		for _, program := range []*sidecar.Program{laptop.program, offed.program} {
			phone := newTestStandingDevice(t, world.testRecordWorld, world.phone)
			phone.program = program
			request := phone.request()
			if onLaptop {
				request.RunnerSidecarId = world.laptop.sidecarId
			}
			phone.approve(phone.review(request))
			world.flush(phone.record)
		}
		world.removePhone()

		read := "paused "
		if onLaptop {
			read = "active "
		}
		testScheduleStates(t, "the laptop, which read them", world.scheduleStates(world.laptop),
			map[sidecar.Id]string{laptop.program.Id: read, offed.program.Id: read})
		unchecked := "off_unchecked " + world.phone.sidecarId.String()
		states := world.scheduleStates(world.fresh)
		if states[laptop.program.Id] != unchecked || states[offed.program.Id] != unchecked && states[offed.program.Id] != "off " {
			t.Errorf("the new device lists %v", states)
		}
		fresh := newTestStandingDevice(t, world.testRecordWorld, world.fresh)
		if schedules, err := sidecar.ProgramSchedulesActiveForTest(t.Context(), fresh.record, fresh.store); err != nil || len(schedules) != 0 {
			t.Errorf("the new device's scheduler runs %v, %v", schedules, err)
		}
	}
}

// Each share a device lists, by its id, as its state and the device that stops it, and those it serves.
func (self *testRecordPastWorld) shareStates(device *testRecordDevice) (map[string]string, []string) {
	self.t.Helper()
	world := newTestShareDevice(self.t, self.testRecordWorld, device)
	views, err := world.shares.Shares(self.t.Context(), sidecar.Id{})
	if err != nil {
		self.t.Fatal(err)
	}
	states := map[string]string{}
	for _, view := range views {
		states[view.ShareId] = view.State + " " + view.UncheckedDevice
	}
	served, err := world.store.CommunityShares(self.t.Context())
	if err != nil {
		self.t.Fatal(err)
	}
	ids := []string{}
	for _, share := range served.Shares {
		ids = append(ids, sidecar.ProgramShareIdText(share.Body.GetShareId()))
	}
	return states, ids
}

// Shares program from device and answers the share's id.
func (self *testRecordPastWorld) share(device *testRecordDevice, program *sidecar.Program) string {
	self.t.Helper()
	world := newTestShareDevice(self.t, self.testRecordWorld, device)
	world.program = program
	result := world.approve(world.review())
	self.flush(world.record)
	return result.ShareId
}

// The laptop shares a program twice and the phone withdraws one of the two, then shares it itself. The new device
// serves neither what the phone withdrew nor what it shared, lists both with the phone's name, and serves the other.
func TestProgramShareARemovedPhoneWithdrewIsNotServed(t *testing.T) {
	world := newTestRecordPastWorld(t)
	laptop := newTestStandingDevice(t, world.testRecordWorld, world.laptop)
	laptop.create()
	withdrawn := world.share(world.laptop, laptop.program)
	kept := world.share(world.laptop, laptop.program)
	phone := newTestShareDevice(t, world.testRecordWorld, world.phone)
	if _, err := phone.shares.Unshare(t.Context(), withdrawn, true); err != nil {
		t.Fatal(err)
	}
	world.flush(phone.record)
	added := world.share(world.phone, laptop.program)
	world.removePhone()

	states, served := world.shareStates(world.laptop)
	if len(states) != 2 || states[kept] != " " || states[added] != " " || !slices.Equal(slices.Sorted(slices.Values(served)), testShareSorted(kept, added)) {
		t.Errorf("the laptop, which read them, lists %v and serves %v", states, served)
	}
	unchecked := "off_unchecked " + world.phone.sidecarId.String()
	states, served = world.shareStates(world.fresh)
	if len(states) != 3 || states[kept] != " " || states[withdrawn] != unchecked || states[added] != unchecked || !slices.Equal(served, []string{kept}) {
		t.Errorf("the new device lists %v and serves %v", states, served)
	}

	fresh := newTestShareDevice(t, world.testRecordWorld, world.fresh)
	for _, shareId := range []string{withdrawn, added} {
		if _, err := fresh.shares.Unshare(t.Context(), shareId, true); err != nil {
			t.Fatal(err)
		}
	}
	world.flush(fresh.record)
	for _, device := range []*testRecordDevice{world.fresh, world.laptop} {
		if states, served := world.shareStates(device); len(states) != 1 || states[kept] != " " || !slices.Equal(served, []string{kept}) {
			t.Errorf("once the person withdrew them a device lists %v and serves %v", states, served)
		}
	}
}

// The programs a device could start, by id to the version each start would take.
func testProgramVersions(t *testing.T, store *sidecar.ProgramStore) map[sidecar.Id]sidecar.Id {
	t.Helper()
	versions, err := store.List(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.DefinitionSnapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Versions) != len(versions) {
		t.Errorf("the snapshot holds %d programs and the list %d", len(snapshot.Versions), len(versions))
	}
	entryIds := map[sidecar.Id]sidecar.Id{}
	for _, version := range versions {
		entryIds[version.Program.Id] = version.EntryId
	}
	return entryIds
}

// The phone edits one of the laptop's two programs and writes one of its own. No text of either starts on the new
// device, the older one least of all: the person picks the text to keep, and the phone's comes without its trust.
func TestProgramARemovedPhoneWroteStartsInNoText(t *testing.T) {
	world := newTestRecordPastWorld(t)
	laptop := newTestStandingDevice(t, world.testRecordWorld, world.laptop)
	laptop.create()
	edited, checked := laptop.program, laptop.ref
	laptop.create()
	untouched := laptop.program
	world.flush(laptop.record)
	phone := newTestStandingDevice(t, world.testRecordWorld, world.phone)
	phone.program, phone.ref = edited, checked
	phone.edit(func(program *sidecar.Program) { program.Description = "The phone's text." })
	written := phone.ref
	phone.create()
	added := phone.program
	world.flush(phone.record)
	world.removePhone()

	laptopStore := newTestStandingDevice(t, world.testRecordWorld, world.laptop).store
	if versions := testProgramVersions(t, laptopStore); len(versions) != 3 || versions[edited.Id] != written.EntryId {
		t.Errorf("the laptop, which read them, starts %v", versions)
	}
	fresh := newTestStandingDevice(t, world.testRecordWorld, world.fresh)
	if versions := testProgramVersions(t, fresh.store); len(versions) != 1 || versions[untouched.Id] == (sidecar.Id{}) {
		t.Errorf("the new device starts %v", versions)
	}
	for _, id := range []sidecar.Id{edited.Id, added.Id} {
		if _, err := fresh.store.Get(t.Context(), id); !errors.Is(err, sidecar.ErrProgramUnchecked) {
			t.Errorf("a start got a text of an unchecked program: %v", err)
		}
	}

	list, err := sidecar.NewProgramList(&sidecar.ProgramListSources{
		Definitions: fresh.store.List, Unchecked: fresh.store.Unchecked, Put: fresh.store.Put, SidecarId: world.fresh.sidecarId,
		Now: world.clock.Now, Tagged: func() bool { return false },
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	view, err := list.List(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	states := map[sidecar.Id]string{}
	for _, row := range view.All {
		states[row.Id] = row.State + " " + row.UncheckedDevice
	}
	unchecked := "off_unchecked " + world.phone.sidecarId.String()
	if len(states) != 3 || states[untouched.Id] != " " || states[edited.Id] != unchecked || states[added.Id] != unchecked {
		t.Errorf("the new device lists %v", states)
	}
	page, err := list.Show(t.Context(), edited.Id)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(page.Actions, []string{"stop", "keep"}) || page.Description != "The phone's text." || len(page.Keep) != 2 ||
		page.Keep[0].Version != written.EntryId || !page.Keep[0].Unchecked || page.Keep[0].SidecarId != world.phone.sidecarId ||
		page.Keep[1].Version != checked.EntryId || page.Keep[1].Unchecked {
		t.Errorf("the program's page: actions %v, texts %+v", page.Actions, page.Keep)
	}

	if _, err := list.Keep(t.Context(), edited.Id, checked.EntryId, nil, false); !errors.Is(err, sidecar.ErrProgramConfirmationRequired) {
		t.Errorf("a text kept with no person's word: %v", err)
	}
	if _, err := list.Keep(t.Context(), edited.Id, checked.EntryId, nil, true); err != nil {
		t.Fatal(err)
	}
	if _, err := list.Keep(t.Context(), added.Id, view.All[0].Id, nil, true); !errors.Is(err, sidecar.ErrProgramNotFound) {
		t.Errorf("another version than the page named: %v", err)
	}
	page, err = list.Show(t.Context(), added.Id)
	if err != nil || len(page.Keep) != 1 {
		t.Fatalf("the page of the phone's own program: %+v, %v", page, err)
	}
	if _, err := list.Keep(t.Context(), added.Id, page.Keep[0].Version, nil, true); err != nil {
		t.Fatal(err)
	}
	world.flush(fresh.record)
	for _, device := range []*testRecordDevice{world.fresh, world.laptop} {
		store := newTestStandingDevice(t, world.testRecordWorld, device).store
		if version, err := store.Get(t.Context(), edited.Id); err != nil || version.Program.Description != edited.Description || !version.Program.Trusted {
			t.Errorf("the kept older text: %+v, %v", version, err)
		}
		if version, err := store.Get(t.Context(), added.Id); err != nil || version.Program.Name != added.Name || version.Program.Trusted {
			t.Errorf("the kept text of the phone: %+v, %v", version, err)
		}
	}
}

// In a browser the person's key is asked for a text that is kept: the phone's, which nobody checked, and the one before
// it too, since with either the program starts again.
func TestProgramKeptInABrowserTakesPresence(t *testing.T) {
	for _, current := range []struct {
		name    string
		checked bool
	}{{name: "the phone's text"}, {name: "the text before it", checked: true}} {
		t.Log(current.name)
		world := newTestRecordPastWorld(t)
		laptop := newTestStandingDevice(t, world.testRecordWorld, world.laptop)
		laptop.create()
		program, checked := laptop.program, laptop.ref
		world.flush(laptop.record)
		phone := newTestStandingDevice(t, world.testRecordWorld, world.phone)
		phone.program, phone.ref = program, checked
		phone.edit(func(program *sidecar.Program) { program.Description = "The phone's text." })
		version := phone.ref.EntryId
		world.flush(phone.record)
		world.removePhone()
		if current.checked {
			version = checked.EntryId
		}

		fresh := newTestStandingDevice(t, world.testRecordWorld, world.fresh)
		list, err := sidecar.NewProgramList(&sidecar.ProgramListSources{
			Definitions: fresh.store.List, Unchecked: fresh.store.Unchecked, Put: fresh.store.Put, SidecarId: world.fresh.sidecarId,
			Now: world.clock.Now, Tagged: func() bool { return false },
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		person := sidecar.NewProgramSaverForTest(t, fresh.store)
		answer := person.Refuse()
		if _, err := list.Keep(t.Context(), program.Id, version, nil, true); !errors.Is(err, sidecar.ErrSidecarActPresence) || len(person.Asked()) != 1 {
			t.Fatalf("refused: %v, asked %v", err, person.Asked())
		}
		if _, err := fresh.store.Get(t.Context(), program.Id); !errors.Is(err, sidecar.ErrProgramUnchecked) {
			t.Fatalf("a text started that the person did not keep: %v", err)
		}
		answer()
		if _, err := list.Keep(t.Context(), program.Id, version, nil, true); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(person.Asked(), []sidecar.HarnessSave{sidecar.HarnessSaveProgram, sidecar.HarnessSaveProgram}) {
			t.Fatalf("asked %v", person.Asked())
		}
		world.flush(fresh.record)
		if kept, err := fresh.store.Get(t.Context(), program.Id); err != nil || (kept.Program.Description == program.Description) != current.checked {
			t.Fatalf("the kept text: %+v, %v", kept, err)
		}
	}
}

// A schedule approved for the text the laptop wrote does not start on the new device once the phone changed the text.
func TestProgramScheduleHoldsForAProgramARemovedPhoneChanged(t *testing.T) {
	world := newTestRecordPastWorld(t)
	laptop := newTestStandingDevice(t, world.testRecordWorld, world.laptop)
	laptop.create()
	review := laptop.review(laptop.request())
	filed := laptop.approve(review)
	_, body := laptop.schedule(filed.ScheduleId)
	phone := newTestStandingDevice(t, world.testRecordWorld, world.phone)
	phone.program, phone.ref = laptop.program, laptop.ref
	phone.edit(func(program *sidecar.Program) { program.Agents[0].Spec.Instructions = "The phone's text." })
	world.flush(phone.record)
	world.removePhone()
	for _, device := range []*testRecordDevice{world.laptop, world.fresh} {
		want := sidecar.ProgramStandingChanged
		if device == world.fresh {
			want = sidecar.ProgramStandingUnproved
		}
		standing := newTestStandingDevice(t, world.testRecordWorld, device)
		start, err := standing.standing.Check(t.Context(), laptop.gate.approvalId, review.Action.Bytes, body)
		if err != nil {
			t.Fatal(err)
		}
		if start.Verdict != want {
			t.Errorf("the start is %v, %q, not %v", start.Verdict, start.Reason, want)
		}
	}
}

// The phone cancels one of the laptop's requests, after it had approved it, and approves another. On the new device
// the first is closed and the second still waits.
func TestRecordApprovalsARemovedPhoneAnswered(t *testing.T) {
	world := newTestRecordPastWorld(t)
	laptop, phone := world.laptop.open(), world.phone.open()
	ids := []sidecar.Id{}
	for _, address := range []string{"198.51.100.7", "198.51.100.8", "198.51.100.9"} {
		request := testRecordParsedRequest(t, world.approvalRequest(world.laptop, testRecordDnsSet(t, address).Bytes, "set it", nil))
		if _, err := laptop.Approvals().FileRequest(request); err != nil {
			t.Fatal(err)
		}
		world.flush(laptop)
		if address != "198.51.100.9" {
			if _, err := phone.Approvals().FileDecision(t.Context(), world.vaultId, world.phone.decide(request), nil); err != nil {
				t.Fatal(err)
			}
		}
		if address != "198.51.100.8" {
			if _, err := phone.Approvals().FileCancel(t.Context(), world.vaultId, world.phone.cancel(request)); err != nil {
				t.Fatal(err)
			}
		}
		world.flush(phone)
		ids = append(ids, request.ApprovalId())
	}
	world.removePhone()

	record := world.fresh.open()
	pending, err := record.Approvals().Pending(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	waiting := []sidecar.Id{}
	for _, request := range pending {
		waiting = append(waiting, request.Request.ApprovalId())
	}
	if !slices.Equal(waiting, []sidecar.Id{ids[1]}) {
		t.Errorf("the new device asks for %v of %v", waiting, ids)
	}
	for index, want := range []error{sidecar.ErrRecordApprovalCancelled, sidecar.ErrRecordApprovalPending, sidecar.ErrRecordApprovalCancelled} {
		if _, err := record.Approvals().Decision(t.Context(), ids[index]); !errors.Is(err, want) {
			t.Errorf("request %d: %v, not %v", index+1, err, want)
		}
	}
	if _, err := world.laptop.open().Approvals().Decision(t.Context(), ids[1]); err != nil {
		t.Errorf("the laptop, which read the approval: %v", err)
	}
}

// The laptop sets a class to 30 days and the phone sets it to keep everything. The new device can take neither the
// phone's word nor the older policy, so nothing of the class expires there until the policy is set again. A policy of
// the phone's that would end entries sooner ends none.
func TestRecordRetentionWaitsForAPolicyOfARemovedPhone(t *testing.T) {
	world := newTestRecordPastWorld(t)
	for _, device := range []*testRecordDevice{world.phone, world.fresh} {
		world.network.AddRepoAdmin(world.laptop.sidecarId, world.vaultId, device.sidecarId)
		if err := world.streams.Grant(world.vaultId, device.sidecarId, sidecartest.RecordStreamsScope{Read: true, Write: true, Deposit: true, Admin: true}); err != nil {
			t.Fatal(err)
		}
	}
	laptop, phone := world.laptop.open(), world.phone.open()
	set := func(record *sidecar.SidecarRecord, class sidecar.RecordClass, days uint32) {
		t.Helper()
		testRetentionSet(t, record, &sidecar.RecordRetentionSetArgs{LogId: world.vaultId, Class: class, KeepDays: days, Confirmed: true})
		world.clock.Advance(time.Second)
	}
	set(laptop, sidecar.RecordClassCoordination, 30)
	set(phone, sidecar.RecordClassCoordination, 0)
	set(phone, sidecar.RecordClassAction, 1)
	note := testRecordAppend(t, laptop, testRecordNote(nil, "kept")).EntryId
	world.flush(laptop)
	world.removePhone()
	world.clock.Advance(60 * testRetentionDay)

	record := world.fresh.open()
	entries := testRetentionEntries(t, record, world.vaultId)
	policy := record.Retention().Policy(world.vaultId, sidecar.RecordClassCoordination)
	if policy == nil || !policy.Default || policy.KeepDays != 0 || !policy.Waits {
		t.Errorf("the new device reads the policy %+v", policy)
	}
	if policy := record.Retention().Policy(world.vaultId, sidecar.RecordClassAction); policy == nil || !policy.Default || !policy.Waits {
		t.Errorf("the new device reads the phone's policy %+v", policy)
	}
	expire := func(record *sidecar.SidecarRecord) []sidecar.Id {
		t.Helper()
		pass, err := record.Retention().Expire(t.Context(), &sidecar.RecordRetentionExpireArgs{LogId: world.vaultId})
		if err != nil {
			t.Fatal(err)
		}
		return pass.Expired
	}
	if expired := expire(record); len(expired) != 0 || entries[note].State != sidecar.RecordEntryLive {
		t.Errorf("the new device expired %v", expired)
	}
	set(record, sidecar.RecordClassCoordination, 30)
	testRetentionEntries(t, record, world.vaultId)
	if policy := record.Retention().Policy(world.vaultId, sidecar.RecordClassCoordination); policy.Waits || policy.KeepDays != 30 {
		t.Errorf("the policy set again is %+v", policy)
	}
	if expired := expire(record); !slices.Equal(expired, []sidecar.Id{note}) {
		t.Errorf("the policy set again expired %v, not the note", expired)
	}
}

// The phone's run, on a device that reads the vault for the first time once the phone is gone: it goes on where its
// newest entries were still judged, over the older ones those vouch for, and forks from none of the older ones. Where
// the phone was removed first nothing of it was judged, and the refusal says so.
func TestSessionContinueStartsOnlyFromACheckedNode(t *testing.T) {
	for _, removedFirst := range []bool{true, false} {
		world := newTestRecordPastWorld(t)
		store, err := sidecartest.NewFakeStore().Root().Directory("session", "session")
		if err != nil {
			t.Fatal(err)
		}
		journal := &testSessionJournalWorld{
			t: t, world: world.testRecordWorld, device: world.phone, store: store, ingest: sidecar.DefaultSidecarSettings().Ingest,
		}
		journal.open(nil)
		source, older := testSessionContinueSource(t, journal, "Which venue fits forty people?", "The loft on Fifth Street.")
		tip := older
		if !removedFirst {
			world.network.SaveConfig()
			world.network.SaveConfig()
			tip = source.message(older, testSessionRebuildUser("Book it for Friday."), "")
			world.flush(journal.record)
			world.network.Revoke(world.laptop.sidecarId, world.phone.sidecarId, 0)
			world.fresh.auth = world.network.Started
		} else {
			world.removePhone()
		}
		plan := func(device *testRecordDevice, at string) (*sidecar.SessionContinuePlan, error) {
			t.Helper()
			continues, err := sidecar.NewSessionContinue(&sidecar.SessionContinueArgs{Reader: device.open().SessionReader()})
			if err != nil {
				t.Fatal(err)
			}
			spec := &sidecar.SessionContinueSpec{RunId: source.run.RunId, Model: testSessionContinueModel}
			if at != "" {
				spec.Act, spec.At = sidecar.SessionContinueActFork, source.nodes[at].journaled.NodeId.String()
			}
			return continues.Plan(t.Context(), spec)
		}
		refused := func(at string, last string) {
			t.Helper()
			_, err := plan(world.fresh, at)
			if !errors.Is(err, sidecar.ErrSessionContinueRefused) || !errors.Is(err, sidecar.ErrSessionRunUnchecked) ||
				!strings.Contains(err.Error(), world.phone.sidecarId.String()) || !strings.Contains(err.Error(), last) {
				t.Errorf("removed first %t: a start at %q: %v", removedFirst, at, err)
			}
		}
		refused(older, "no node before it was")
		// the run's page says once by whom, and which nodes, where nobody had checked it
		page, err := world.fresh.open().SessionReader().Page(t.Context(), &sidecar.SessionPageArgs{RunId: source.run.RunId, NodeCount: 16})
		if err != nil || len(page.Nodes) == 0 {
			t.Fatalf("removed first %t: the page %+v, %v", removedFirst, page, err)
		}
		if removedFirst != (page.UncheckedFrom != nil && *page.UncheckedFrom == world.phone.sidecarId) || removedFirst != (0 < page.UncheckedCount) {
			t.Errorf("removed first %t: the page names %v for %d nodes", removedFirst, page.UncheckedFrom, page.UncheckedCount)
		}
		for _, node := range page.Nodes {
			if node.Unchecked != removedFirst || node.HiddenBy != nil {
				t.Errorf("removed first %t: node %+v", removedFirst, node)
			}
		}
		if removedFirst {
			refused("", "no node before it was")
			if plan, err := plan(world.laptop, ""); err != nil || plan.NodeId != source.nodes[tip].journaled.NodeId {
				t.Errorf("the laptop, which read the run: %+v, %v", plan, err)
			}
			continue
		}
		for _, at := range []string{"", tip} {
			if plan, err := plan(world.fresh, at); err != nil || plan.NodeId != source.nodes[tip].journaled.NodeId || plan.Cut || plan.Tainted {
				t.Errorf("a start at the checked tip: %+v, %v", plan, err)
			}
		}
	}
}

// A run's problem reports have a limit, so a report of the run that nobody checked refuses the next one: it counts, and
// nothing says for how much. The reports of another run go on.
func TestThreadReportsOfARunARemovedPhoneReported(t *testing.T) {
	world := newTestRecordPastWorld(t)
	run, other := sidecar.NewId(), sidecar.NewId()
	report := func(device *testRecordDevice, runId sidecar.Id, title string) error {
		t.Helper()
		record := device.open()
		agentId, call := sidecar.NewId(), sha256.Sum256([]byte(title))
		_, err := testThreadStore(t, record).File(t.Context(), &sidecar.ThreadFileArgs{
			Thread: &sidecar.Thread{
				Kind: sidecar.ThreadKindProblem, Title: title, Why: "No such tool.", Next: "blocking", Where: sidecar.ThreadWhere{Fingerprint: call[:]},
				Source: sidecar.ThreadSource{Kind: sidecar.ThreadSourceRun, RunId: &runId, AgentId: &agentId, Session: "local"},
			},
			Source: sidecar.RecordSourceObserved, Agent: true,
		})
		world.flush(record)
		return err
	}
	if err := report(world.phone, run, "Missing tool"); err != nil {
		t.Fatal(err)
	}
	world.removePhone()
	if err := report(world.fresh, run, "Missing file"); !errors.Is(err, sidecar.ErrThreadVaultUnavailable) {
		t.Errorf("the new device's report of the phone's run: %v", err)
	}
	if err := report(world.fresh, other, "Missing file"); err != nil {
		t.Errorf("the new device's report of another run: %v", err)
	}
	if err := report(world.laptop, run, "Missing word"); err != nil {
		t.Errorf("the report of the laptop, which read the phone's: %v", err)
	}
}

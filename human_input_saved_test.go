//go:build !ios_extension && !sidecar_http

// Exercise the actual device seals against in-memory signed ReaderKeys
// and repos. No system keychain, daemon or account participates.
package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

// A saved value stays masked, owner-bound, destination-bound and absent
// from the metadata. A stale erase must leave the standing record intact.
func TestHumanInputSavedOwnerAndBinding(t *testing.T) {
	world, _, definitions, device := newTestConnectionWorld(t)
	ctx := context.Background()
	listStore := &testRedactionListStore{}
	store := &humanSecretStore{store: device.store, list: newTestRedactionList(t, listStore, 10)}
	field := HumanInputField{Label: "demo input", Kind: "password"}
	value := []byte("synthetic-private-input-one")
	destination := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	if err := store.Save(ctx, destination, field, value); err != nil {
		t.Fatal(err)
	}
	if err := store.Save(ctx, destination, field, value); err == nil || len(device.repos.created) != 1 {
		t.Fatal("a repeated name allocated another repo")
	}
	id := device.repos.created[0]
	content := world.file(id, humanSecretFile)
	if len(content) == 0 || bytes.Contains(content, value) || bytes.Contains(listStore.data, value) {
		t.Fatal("no encrypted record or an exposed input")
	}
	if _, err := parseHumanSecret(append(bytes.Clone(content[:len(content)-1]), []byte(`,"new":true}`)...)); err == nil {
		t.Fatal("an unknown field would be lost on keeper write")
	}
	first, err := store.listSaved(ctx)
	if err != nil || len(first) != 1 || first[0].Destination != destination || first[0].Name != field.Label || first[0].LastUsedAtMs != 0 {
		t.Fatal("missing or inaccurate metadata")
	}
	other := NewId()
	peer := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &other, consented: true}, definitions, nil)
	remote := &humanSecretStore{store: peer.store, list: newTestRedactionList(t, &testRedactionListStore{}, 11)}
	if saved, err := remote.listSaved(ctx); err != nil || len(saved) != 0 {
		t.Fatal("another member listed this input")
	}
	if got, _, err := remote.Open(ctx, destination, field.Label); err == nil || got != nil {
		t.Fatal("another member opened this input")
	}
	if bound, err := remote.Binding(ctx, field.Label); err == nil || bound != nil {
		t.Fatal("another member read where this input goes")
	}
	if bound, err := store.Binding(ctx, field.Label); err != nil || *bound != first[0] {
		t.Fatal("the binding is not the saved one, or reading it counted as a use")
	}
	swapped := destination
	swapped.ConnectionId = NewId()
	if got, _, err := store.Open(ctx, swapped, field.Label); err == nil || got != nil {
		t.Fatal("reused a value on a different connection")
	}
	// Even rewriting both the public destination and the derived purpose
	// cannot move the authenticated ciphertext to that connection.
	record, err := parseHumanSecret(content)
	if err != nil {
		t.Fatal(err)
	}
	record.Info.Destination = swapped
	record.Value.Purpose = record.Info.purpose()
	forged, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	world.put(id, humanSecretFile, forged)
	if got, _, err := store.Open(ctx, swapped, field.Label); err == nil || got != nil {
		t.Fatal("a substituted destination opened the old entry")
	}
	world.put(id, humanSecretFile, content)
	got, _, err := store.Open(ctx, destination, field.Label)
	defer clear(got)
	if err != nil || !bytes.Equal(got, value) {
		t.Fatal("the originating member could not recover the saved input")
	}
	last, err := store.listSaved(ctx)
	if err != nil || len(last) != 1 || last[0].LastUsedAtMs < first[0].SavedAtMs {
		t.Fatal("the last use was lost")
	}
	if store.erase(ctx, first[0]) == nil || store.erase(ctx, last[0]) != nil {
		t.Fatal("erase was not tied to the displayed entry")
	}
	if saved, err := store.listSaved(ctx); err != nil || len(saved) != 0 {
		t.Fatal("erase did not remove the repo")
	}
	view, err := store.list.List()
	if err != nil || len(view.Entries) != 1 || view.Entries[0].State != RedactionStateRedact {
		t.Fatal("permanent masking was lost after erase")
	}
}

// One device of the member's, with a run on it whose person confirms.
type testHumanSavedUse struct {
	device  *testConnectionDevice
	store   *humanSecretStore
	host    *testHumanHost
	input   *HumanInput
	request HumanInputRequest
}

func newTestHumanSavedUse(t *testing.T, device *testConnectionDevice, destination HumanDestination, seed uint64) *testHumanSavedUse {
	t.Helper()
	use := &testHumanSavedUse{device: device, host: &testHumanHost{text: "synthetic-private-input-typed"},
		store:   &humanSecretStore{store: device.store, list: newTestRedactionList(t, &testRedactionListStore{}, seed)},
		request: HumanInputRequest{RunId: NewId(), Tool: "service_call", Destination: destination}}
	settings := DefaultHumanInputSettings()
	settings.DeviceId, settings.Host, settings.Vault, settings.Clock = device.id, use.host, use.store, device.world.clock
	input, err := NewHumanInput(settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { input.EndRun(use.request.RunId) })
	use.input = input
	return use
}

// Fills one call of the run with field: what it got, "" for a refusal, and
// whether the person was asked.
func (self *testHumanSavedUse) fill(t *testing.T, field HumanInputField) (value string, asked bool) {
	t.Helper()
	calls := self.host.calls
	self.host.use = ""
	if !field.Saved {
		self.host.use = HumanInputUseRun
	}
	values, err := self.input.resolve(t.Context(), self.request, []HumanInputField{field})
	if err != nil {
		if !errors.Is(err, ErrHumanInputUnavailable) {
			t.Fatal(err)
		}
		return "", self.host.calls != calls
	}
	defer values.close()
	return string(values.byField[field]), self.host.calls != calls
}

// Whether the run holds a copy of field.
func (self *testHumanSavedUse) holds(field HumanInputField) bool {
	self.input.stateLock.Lock()
	defer self.input.stateLock.Unlock()
	run := self.input.runs[self.request.RunId]
	return run != nil && run.held[humanInputKey{field: field, destination: self.request.Destination}] != nil
}

// An erased value ends in the runs that a person confirmed it for already,
// on the device where they erase it and on their others as soon as those
// hear of it. Other saved values of a run still fill, and so does one that
// was typed for it. A name that is saved again is another value. A device
// whose consent was withdrawn fills none.
func TestHumanInputEraseEndsRunningUse(t *testing.T) {
	world, member, definitions, device := newTestConnectionWorld(t)
	peer := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil)
	ctx := t.Context()
	destination := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	here, there := newTestHumanSavedUse(t, device, destination, 20), newTestHumanSavedUse(t, peer, destination, 21)
	erased, kept := HumanInputField{Label: "erased", Saved: true}, HumanInputField{Label: "kept", Saved: true}
	typed := HumanInputField{Kind: "text", Label: "typed"}
	want := map[HumanInputField]string{erased: "synthetic-private-input-erased", kept: "synthetic-private-input-kept", typed: here.host.text}
	for _, field := range []HumanInputField{erased, kept} {
		if err := here.store.Save(ctx, destination, HumanInputField{Kind: "password", Label: field.Label}, []byte(want[field])); err != nil {
			t.Fatal(err)
		}
	}
	for _, asks := range []bool{true, false} {
		for _, use := range []*testHumanSavedUse{here, there} {
			for _, field := range []HumanInputField{erased, kept, typed} {
				if value, asked := use.fill(t, field); value != want[field] || asked != asks {
					t.Fatalf("%s is filled %t, asked %t", field.Label, value == want[field], asked)
				}
			}
		}
	}

	shown, err := here.store.listSaved(ctx)
	if err != nil || len(shown) != 2 || shown[0].Name != erased.Label {
		t.Fatal("the saved values are not listed")
	}
	if err := here.store.erase(ctx, shown[0]); err != nil {
		t.Fatal(err)
	}
	if here.holds(erased) {
		t.Fatal("this device's run keeps a copy of the erased value")
	}
	// the log's entry reaches the other device, which fills nothing just then
	there.store.store.savedUses.tell()
	if there.holds(erased) {
		t.Fatal("the other device's run keeps a copy of the erased value")
	}
	for _, use := range []*testHumanSavedUse{here, there} {
		if value, asked := use.fill(t, erased); value != "" || asked {
			t.Fatalf("the erased value fills another call: %t, asked %t", value != "", asked)
		}
		for _, field := range []HumanInputField{kept, typed} {
			if value, asked := use.fill(t, field); value != want[field] || asked {
				t.Fatalf("%s ended with another value, asked %t", field.Label, asked)
			}
		}
	}

	// saved again under its name, it is another value, which each run asks about anew
	want[erased] = "synthetic-private-input-anew"
	if err := here.store.Save(ctx, destination, HumanInputField{Kind: "password", Label: erased.Label}, []byte(want[erased])); err != nil {
		t.Fatal(err)
	}
	for _, use := range []*testHumanSavedUse{here, there} {
		if value, asked := use.fill(t, erased); value != want[erased] || !asked {
			t.Fatalf("a name saved again is filled as saved now %t, asked %t", value == want[erased], asked)
		}
	}

	world.withdraw(member, peer.id)
	if value, _ := there.fill(t, kept); value != "" || there.holds(kept) {
		t.Fatal("a device whose consent was withdrawn fills a saved value")
	}
	if value, asked := here.fill(t, kept); value != want[kept] || asked {
		t.Fatal("the withdrawal of another device ended the use on this one")
	}
}

// A device hears of an erasure on another by the entries of the log, and
// looks at once at what its runs hold.
func TestHumanInputSavedUsesHearTheLog(t *testing.T) {
	_, _, _, device := newTestConnectionWorld(t)
	running := testComputeSidecar()
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	running.ctx = ended
	running.compute.Store(newSidecarComputeComponents(running, []*sidecarComputeRegistration{
		newSidecarComputeRegistration(connectionComponentName, func(*Sidecar) (*ConnectionStore, error) { return device.store, nil }, nil),
	}))
	store, heard := &humanSecretStore{store: device.store}, 0
	stop := store.Watch(func() { heard += 1 })
	authority := newTestActAuthority()
	remove := running.InstallAuthority(authority)
	defer remove()
	if heard != 1 {
		t.Fatalf("a new state was heard %d times", heard)
	}
	entry := &SidecarAuthorityEntry{Pin: authority.Pin(), TimeMs: 1, Applied: true}
	running.notifySidecarEntryListeners(entry)
	if heard != 2 {
		t.Fatalf("a new state and an entry of the log were heard %d times", heard)
	}
	stop()
	running.notifySidecarEntryListeners(entry)
	if heard != 2 {
		t.Fatal("a holder that ended still hears")
	}
}

// No one-time code, unbound destination, list failure or lost write can
// leave a saved value. Errors never include the attempted contents.
func TestHumanInputSavedRefusals(t *testing.T) {
	_, _, _, device := newTestConnectionWorld(t)
	ctx := context.Background()
	listStore := &testRedactionListStore{fail: errors.New("synthetic list failure")}
	store := &humanSecretStore{store: device.store, list: newTestRedactionList(t, listStore, 12)}
	destination := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	field := HumanInputField{Label: "sample", Kind: "text"}
	value := []byte("synthetic-private-input-two")
	refuse := func(where HumanDestination, input HumanInputField) {
		t.Helper()
		if err := store.Save(ctx, where, input, value); err != ErrHumanInputUnavailable {
			t.Fatal("save failed to refuse safely")
		}
	}
	refuse(destination, field)
	store.list = newTestRedactionList(t, &testRedactionListStore{}, 13)
	refuse(destination, HumanInputField{Kind: "code", Label: "sample"})
	refuse(HumanDestination{}, field)
	if len(device.repos.created) != 0 {
		t.Fatal("a failed precondition created a repo")
	}
	device.repos.failWrites(errors.New("synthetic write failure"))
	refuse(destination, field)
	if len(device.repos.deleted) != 1 || device.repos.deleted[0] != device.repos.created[0] {
		t.Fatal("a failed save left a repo")
	}
}

// A device asks core again after each change to its network, and knows no answer until then: saving a value, or using a
// saved one, at that moment waits for the answer, where asking once would have refused the person's whole answer. An
// answer that never comes, or that says no, refuses it.
func TestHumanInputSavedWaitsToHearWhatTheNetworkKeeps(t *testing.T) {
	_, _, _, device := newTestConnectionWorld(t)
	ctx := context.Background()
	store := &humanSecretStore{store: device.store, list: newTestRedactionList(t, &testRedactionListStore{}, 14)}
	destination := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	field := HumanInputField{Label: "sample", Kind: "password"}
	value := []byte("synthetic-private-input-three")
	device.repos.versionless = false
	waits := 0
	late := func(_ context.Context, timeout time.Duration) (bool, error) {
		waits += 1
		if timeout != DefaultOauthSettings().ConnectionGateWaitMax || timeout <= 0 {
			t.Errorf("waits %v for the answer", timeout)
		}
		return true, nil
	}
	never := func(context.Context, time.Duration) (bool, error) { return false, ErrEvsFormat2GateUnknown }

	for _, refused := range []func(context.Context, time.Duration) (bool, error){never, nil} {
		device.repos.awaitVersionless = refused
		if err := store.Save(ctx, destination, field, value); !errors.Is(err, ErrHumanInputUnavailable) || len(device.repos.created) != 0 {
			t.Fatalf("a save the network does not keep: %v, %d repos", err, len(device.repos.created))
		}
	}
	device.repos.awaitVersionless = late
	if err := store.Save(ctx, destination, field, value); err != nil {
		t.Fatalf("a save whose answer came late: %v", err)
	}
	got, _, err := store.Open(ctx, destination, field.Label)
	defer clear(got)
	if err != nil || !bytes.Equal(got, value) || waits != 2 {
		t.Fatalf("a saved value whose answer came late: %v, %d waits", err, waits)
	}
	for _, refused := range []func(context.Context, time.Duration) (bool, error){never, nil} {
		device.repos.awaitVersionless = refused
		if got, _, err := store.Open(ctx, destination, field.Label); !errors.Is(err, ErrHumanInputUnavailable) || got != nil {
			t.Fatalf("a saved value with no answer: %v", err)
		}
	}
}

// Another of the member's devices makes a secret repo at this moment, for a connection or a value of its own, or left it
// half made: it can hold no saved value, so the person's stand, open and are erased beside it. A repo that may hold one
// still refuses them all, since its name may be the same.
func TestHumanInputSavedBesideAHalfMadeRepo(t *testing.T) {
	unformed, unkeyed, keying, deleted := testPlanRepoErrors()
	for _, row := range []struct {
		err    error
		stands bool
	}{{err: unformed, stands: true}, {err: deleted, stands: true}, {err: unkeyed}, {err: keying}} {
		world, member, _, device := newTestConnectionWorld(t)
		// none of these repos settles, however long a call waits for it
		device.store.settings.ListRepoWaitCount = 0
		store := &humanSecretStore{store: device.store, list: newTestRedactionList(t, &testRedactionListStore{}, 10)}
		destination, value := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}, []byte("synthetic-private-input-three")
		if err := store.Save(t.Context(), destination, HumanInputField{Label: "first", Kind: "text"}, value); err != nil {
			t.Fatal(err)
		}
		other := world.newRepo(member)
		device.repos.failReads(func(repoId Id) error {
			if repoId == other {
				return row.err
			}
			return nil
		})
		opened, _, err := store.Open(t.Context(), destination, "first")
		if (err == nil) != row.stands || row.stands && !bytes.Equal(opened, value) {
			t.Errorf("a saved value beside a repo that answers %v: %v", row.err, err)
		}
		if err := store.Save(t.Context(), destination, HumanInputField{Label: "second", Kind: "text"}, value); (err == nil) != row.stands {
			t.Errorf("a value saved beside a repo that answers %v: %v", row.err, err)
		}
		saved, err := store.listSaved(t.Context())
		if (err == nil) != row.stands || row.stands && len(saved) != 2 {
			t.Errorf("beside a repo that answers %v the person sees %d saved values, %v", row.err, len(saved), err)
		}
		if row.stands {
			if err := store.erase(t.Context(), saved[0]); err != nil {
				t.Errorf("an erase beside a repo that answers %v: %v", row.err, err)
			}
		}
	}
}

// A repo that another of the member's devices filed a moment ago is unreadable here until its key and its activation
// arrive. A value the person typed is saved, and a saved one named, listed and opened, once they have, where one look
// would have refused the call and dropped the whole answer; a repo that stays unreadable still refuses it.
func TestHumanInputSavedWaitsForAnotherDevicesRepo(t *testing.T) {
	_, unkeyed, keying, _ := testPlanRepoErrors()
	world, member, _, device := newTestConnectionWorld(t)
	world.clock.firesWaits = true
	device.store.settings.ListRepoWaitCount = 2
	store := &humanSecretStore{store: device.store, list: newTestRedactionList(t, &testRedactionListStore{}, 15)}
	destination, value := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}, []byte("synthetic-private-input-four")
	if err := store.Save(t.Context(), destination, HumanInputField{Label: "first", Kind: "text"}, value); err != nil {
		t.Fatal(err)
	}
	other := world.newRepo(member)
	// what act answers while the other repo answers each of answers in turn, and then its file; the call waits twice
	beside := func(answers []error, act func() error) error {
		device.repos.failReads(func(repoId Id) error {
			if repoId != other || len(answers) == 0 {
				return nil
			}
			answer := answers[0]
			answers = answers[1:]
			return answer
		})
		defer device.repos.failReads(nil)
		waited := world.clock.waitCount.Value()
		done := make(chan error, 1)
		go func() {
			done <- act()
		}()
		for wait := range 2 {
			for {
				count, changed := world.clock.waitCount.Get()
				if waited+wait < count {
					break
				}
				select {
				case err := <-done:
					return fmt.Errorf("answered after %d waits: %w", wait, err)
				case <-changed:
				}
			}
			world.clock.Advance(device.store.settings.ListRepoWait)
		}
		return <-done
	}
	settling := []error{unkeyed, keying}
	acts := map[string]func() error{
		"a save": func() error {
			return store.Save(t.Context(), destination, HumanInputField{Label: "second", Kind: "text"}, value)
		},
		"a saved value's name": func() error {
			_, err := store.Binding(t.Context(), "first")
			return err
		},
		"a saved value": func() error {
			opened, _, err := store.Open(t.Context(), destination, "first")
			if err == nil && !bytes.Equal(opened, value) {
				err = errors.New("another value")
			}
			return err
		},
		"the list": func() error {
			_, err := store.listSaved(t.Context())
			return err
		},
	}
	for what, act := range acts {
		if err := beside(settling, act); err != nil {
			t.Errorf("%s beside a repo that settles: %v", what, err)
		}
	}
	stays := []error{unkeyed, unkeyed, unkeyed}
	created := len(device.repos.created)
	err := beside(stays, func() error {
		return store.Save(t.Context(), destination, HumanInputField{Label: "third", Kind: "text"}, value)
	})
	if err != ErrHumanInputUnavailable || len(device.repos.created) != created {
		t.Errorf("a save beside a repo that stays unreadable: %v, with %d repos made", err, len(device.repos.created)-created)
	}
	err = beside(stays, func() error {
		_, err := store.Binding(t.Context(), "third")
		return err
	})
	if !errors.Is(err, errHumanInputUnread) || !errors.Is(err, ErrHumanInputUnavailable) {
		t.Errorf("a name beside a repo that stays unreadable: %v", err)
	}
}

// Two devices save one name at the same moment, and neither saw the other's. Neither value fills a call, since nobody can
// say which one was meant, and the person is told why. Every other name stands, both are listed, and once the person has
// erased one the other works again.
func TestHumanInputSavedTwiceByTwoDevices(t *testing.T) {
	world, member, definitions, laptop := newTestConnectionWorld(t)
	desktop := newTestConnectionDevice(t, world, &testDeviceSealDeviceArgs{member: &member, consented: true}, definitions, nil)
	here := &humanSecretStore{store: laptop.store, list: newTestRedactionList(t, &testRedactionListStore{}, 10)}
	there := &humanSecretStore{store: desktop.store, list: newTestRedactionList(t, &testRedactionListStore{}, 11)}
	first := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	second := HumanDestination{Origin: "https://demo.example:443", ConnectionId: NewId()}
	pin, other := HumanInputField{Label: "bank pin", Kind: "password"}, HumanInputField{Label: "docker hub", Kind: "token"}
	if err := here.Save(t.Context(), first, other, []byte("synthetic-token")); err != nil {
		t.Fatal(err)
	}
	saved := false
	world.beforeWrite = func(Id, Id) {
		if saved {
			return
		}
		// the laptop has listed the names and not yet written its own
		saved = true
		if err := there.Save(t.Context(), second, pin, []byte("synthetic-desktop-pin")); err != nil {
			t.Error(err)
		}
	}
	if err := here.Save(t.Context(), first, pin, []byte("synthetic-laptop-pin")); err != nil {
		t.Fatal(err)
	}
	for _, store := range []*humanSecretStore{here, there} {
		if value, _, err := store.Open(t.Context(), first, pin.Label); err == nil {
			t.Fatalf("a name saved twice opened %q", value)
		}
		if _, err := store.Binding(t.Context(), pin.Label); !errors.Is(err, ErrHumanInputSavedTwice) || !errors.Is(err, ErrHumanInputUnavailable) {
			t.Fatalf("a name saved twice is refused with %v", err)
		}
		if err := store.Save(t.Context(), first, pin, []byte("synthetic-third-pin")); err == nil {
			t.Fatal("a name saved twice was saved a third time")
		}
		if value, _, err := store.Open(t.Context(), first, other.Label); err != nil || string(value) != "synthetic-token" {
			t.Fatalf("another name beside one saved twice: %q, %v", value, err)
		}
	}
	listed, err := there.listSaved(t.Context())
	if err != nil || len(listed) != 3 || listed[0].Name != pin.Label || listed[1].Name != pin.Label || listed[2].Name != other.Label {
		t.Fatalf("the person sees %+v, %v", listed, err)
	}
	for _, info := range listed[:2] {
		if info.Destination == second {
			if err := here.erase(t.Context(), info); err != nil {
				t.Fatal(err)
			}
		}
	}
	if value, _, err := there.Open(t.Context(), first, pin.Label); err != nil || string(value) != "synthetic-laptop-pin" {
		t.Fatalf("the value that was kept: %q, %v", value, err)
	}
}

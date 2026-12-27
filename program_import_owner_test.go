//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// Exercise the encrypted store on an actual enrolled test instance.
func testImportReceipt(t *testing.T) (SidecarStore, Id, programVaultScope, *ProgramVersion) {
	t.Helper()
	instance, _, _ := enrolledInstance(t)
	program, _ := testProgramImportDefinition(t)
	device := NewId()
	scope := programVaultScope{memberId: NewId(), vaultId: NewId()}
	v := &ProgramVersion{Program: program, EntryId: NewId(), WriterSidecarId: device, Source: RecordSourceApprover}
	return instance.Store(&testNetworkId), device, scope, v
}

func TestProgramImportOwnerReceipt(t *testing.T) {
	store, device, scope, v := testImportReceipt(t)
	open := func() *programImportReceipt {
		t.Helper()
		key, err := importReceiptFor(store, testNetworkId, device, scope, v)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	seal := ProgramSha256{1, 3, 5}
	agent := NewId()
	key := open()
	if err := key.save(seal, agent); err != nil {
		t.Fatal(err)
	}
	if err := key.save(seal, NewId()); err == nil {
		t.Fatal("rebound the existing subject")
	}
	check := func() {
		t.Helper()
		got, id, err := open().recover()
		if err != nil || got != seal || id != agent {
			t.Fatalf("lost the encrypted receipt: %v", err)
		}
	}
	check()
	original := *v
	network := testNetworkId
	for _, field := range []*Id{&network, &device, &scope.memberId, &scope.vaultId, &v.Program.Id, &v.EntryId} {
		old := *field
		*field = NewId()
		candidate, err := importReceiptFor(store, network, device, scope, v)
		if err == nil {
			if candidate.key == key.key {
				t.Fatal("identity crossed the receipt key")
			}
			if _, _, err := candidate.recover(); err == nil {
				t.Fatal("recovered a receipt under a changed identity")
			}
		}
		*field = old
	}
	check()
	v.Source = RecordSourceObserved
	if _, err := importReceiptFor(store, testNetworkId, device, scope, v); err == nil {
		t.Fatal("accepted an observed import")
	}
	*v = original
	v.Program.Import.Snapshot = seal.String()
	if changed := open(); changed.key == key.key {
		t.Fatal("used the old installation seal for a changed snapshot")
	}
}

func TestProgramImportOwnerRemovalHold(t *testing.T) {
	store, device, scope, v := testImportReceipt(t)
	key, err := importReceiptFor(store, testNetworkId, device, scope, v)
	if err != nil {
		t.Fatal(err)
	}
	agent := NewId()
	seal := ProgramSha256{2}
	if err := key.save(seal, agent); err != nil {
		t.Fatal(err)
	}
	marker := ProgramSha256{3}
	if err := key.add(key.key+".removed", marker[:]); err != nil {
		t.Fatal(err)
	}
	reopened, err := importReceiptFor(store, testNetworkId, device, scope, v)
	if err != nil {
		t.Fatal(err)
	}
	if got, id, err := reopened.recover(); err == nil || got != (ProgramSha256{}) || id != (Id{}) {
		t.Fatal("used a held install on restart")
	}
	if err := reopened.add(reopened.key+".removed", marker[:]); err == nil {
		t.Fatal("replayed a staged removal")
	}
	v.EntryId = NewId()
	next, err := importReceiptFor(store, testNetworkId, device, scope, v)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := next.recover(); !errors.Is(err, ErrSidecarStoreAbsent) {
		t.Fatal("old version crossed to the new entry")
	}
	if err := next.save(ProgramSha256{4}, agent); err != nil {
		t.Fatal(err)
	}
}

func TestProgramImportOwnerReceiptRefusals(t *testing.T) {
	store, device, scope, v := testImportReceipt(t)
	for _, length := range []int{0, 1, 47, 48, 49} {
		v.EntryId = NewId()
		key, err := importReceiptFor(store, testNetworkId, device, scope, v)
		if err != nil {
			t.Fatal(err)
		}
		if err := key.add(key.key, make([]byte, length)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := key.recover(); err == nil {
			t.Fatalf("used a damaged %d-byte receipt", length)
		}
	}
	v.EntryId = NewId()
	key, err := importReceiptFor(store, testNetworkId, device, scope, v)
	if err != nil {
		t.Fatal(err)
	}
	if key.save(ProgramSha256{}, NewId()) == nil || key.save(ProgramSha256{1}, v.Program.Id) == nil || key.save(ProgramSha256{1}, Id{}) == nil {
		t.Fatal("missing seal or reused identity")
	}
	var owner *programImportOwner
	if owner.current(t.Context()) == nil || owner.SaveImport(t.Context(), nil) == nil {
		t.Fatal("unenrolled owner")
	}
	if _, err := owner.ListImports(t.Context()); err == nil {
		t.Fatal("read an unenrolled vault")
	}
}

func TestProgramImportOwnerSignedOnly(t *testing.T) {
	settings, host := testImportLive(t, nil)
	state := host.saved[0]
	state.Phase = "unavailable"
	state.Seal = ProgramSha256{}
	state.Live = &ProgramImportLive{Talk: true}
	rows, err := settings.InstalledPacks(t.Context(), "")
	if err != nil || len(rows) != 1 || rows[0].Live != nil || rows[0].Reference == nil || rows[0].Phase != "unavailable" {
		t.Fatalf("signed-only view gained or lost a capability: %v", err)
	}
	if _, _, _, err := settings.currentImport(t.Context(), rows[0].Reference.Name); err == nil {
		t.Fatal("signed-only reference opened a runtime")
	}
	state.Seal = ProgramSha256{3}
	state.billingAgentId = NewId()
	state.installedEntryId = NewId()
	raw, err := json.Marshal(rows[0])
	if err != nil || bytes.Contains(raw, []byte(`"seal"`)) || bytes.Contains(raw, []byte(`"billing_agent_id"`)) || bytes.Contains(raw, []byte(`"installed_entry_id"`)) {
		t.Fatal("disclosed a private receipt")
	}
}

// Return a provisional lease on an early refusal, even after cancellation.
// Never touch a lease that reached an append attempt or a signed entry.
func TestProgramImportOwnerEarlyRefusal(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	owner := &programImportOwner{}
	releases := 0
	release := func(ctx context.Context) error {
		if err := ctx.Err(); err != nil {
			t.Fatal(err)
		}
		releases++
		return nil
	}
	state := &ProgramImportProgress{rollback: release}
	if err := owner.saveNewImport(ctx, state); !errors.Is(err, ErrProgramImportChanged) || state.rollback != nil || releases != 1 {
		t.Fatal(err, releases)
	}
	state.rollback = release
	if err := owner.replaceImport(ctx, nil, state); err == nil || state.rollback != nil || releases != 2 {
		t.Fatal(err, releases)
	}
	state.rollback = release
	state.installedEntryId = NewId()
	if err := owner.saveNewImport(ctx, state); err == nil || releases != 2 {
		t.Fatal(err, releases)
	}
	state.installedEntryId = Id{}
	state.rollback = nil
	if err := owner.saveNewImport(ctx, state); err == nil || releases != 2 {
		t.Fatal(err, releases)
	}
}

// A vault that holds one record its person removed.
type importRemovedFixture struct {
	*importRunnerFixture
	versions []*ProgramVersion
}

// The record the person removed, by its name.
func (self *importRemovedFixture) removedImport(ctx context.Context, name string) (*ProgramImportReference, error) {
	version, err := removedImportVersion(self.versions, name)
	if err != nil || version == nil {
		return nil, err
	}
	return version.Program.Import.clone(), nil
}

// The name reads as removed only once nothing is installed under it, from its newest removal. The list of installations
// and every act still find nothing.
func TestProgramImportShownAfterRemoval(t *testing.T) {
	removal := func(push int64, commit string) *ProgramVersion {
		p, _ := testProgramImportDefinition(t)
		p.Import.Removed, p.Import.Enclave, p.Import.Snapshot = true, "", ""
		p.Import.Fields.Commit = strings.Repeat(commit, 40)
		return &ProgramVersion{Program: p, EntryId: NewId(), Source: RecordSourceApprover, PushTimeMillis: push}
	}
	host := &importRemovedFixture{importRunnerFixture: &importRunnerFixture{importFixture: testImportFixture(t)},
		versions: []*ProgramVersion{removal(2, "c"), removal(3, "d"), removal(1, "a")}}
	settings := DefaultProgramSettings()
	settings.ImportHost = host
	name := host.versions[0].Program.Import.Name
	rows, err := settings.ShownPacks(t.Context(), name)
	if err != nil || len(rows) != 1 || rows[0].Phase != "removed" || !rows[0].Reference.Removed || rows[0].Live != nil ||
		rows[0].Reference.Fields.Commit != strings.Repeat("d", 40) {
		t.Fatalf("removed row %+v, %v", rows, err)
	}
	// the daemon answers ur import show with the same row
	methods := programPackDaemonMethods(func(context.Context, *DaemonCall) bool { return false }, func(*DaemonCall, string) (*ProgramSettings, error) { return settings, nil })
	index := slices.IndexFunc(methods, func(method *DaemonMethod) bool { return method.Name == DaemonMethodPackList })
	params, err := json.Marshal(&ProgramPackRequest{Input: name})
	if err != nil {
		t.Fatal(err)
	}
	answer, err := methods[index].Handler(t.Context(), &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: params})
	if answered, _ := answer.([]*ProgramImportProgress); err != nil || len(answered) != 1 || answered[0].Phase != "removed" || answered[0].Reference.Fields.Commit != strings.Repeat("d", 40) {
		t.Fatalf("the daemon's answer on the removed import: %+v, %v", answer, err)
	}
	if rows, err := settings.ShownPacks(t.Context(), ""); err != nil || len(rows) != 0 {
		t.Fatalf("the installed list holds a removed row: %+v, %v", rows, err)
	}
	if _, err := settings.ShownPacks(t.Context(), "never-installed"); !errors.Is(err, ErrProgramNotFound) {
		t.Fatal(err)
	}
	if _, err := settings.InstalledPacks(t.Context(), name); !errors.Is(err, ErrProgramNotFound) {
		t.Fatal(err)
	}
	live, _ := testProgramImportDefinition(t)
	host.saved = []*ProgramImportProgress{{Phase: "ready", Reference: live.Import}}
	if rows, err := settings.ShownPacks(t.Context(), name); err != nil || len(rows) != 1 || rows[0].Phase != "ready" {
		t.Fatalf("installed again %+v, %v", rows, err)
	}
	host.saved = nil
	host.versions[0].Source = RecordSourceUnknown
	if _, err := settings.ShownPacks(t.Context(), name); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatalf("an unapproved removal: %v", err)
	}
}

// A published update ends the enclave it replaced: a running machine is stopped before its snapshot goes, a stopped one
// loses its snapshot alone, and neither outlives a refusal unsaid (§43.16; IMP-12).
func TestProgramImportOwnerRetiresReplaced(t *testing.T) {
	errErase := errors.New("the archive is still there")
	for _, c := range []struct {
		state  protocol.EnclaveState
		other  bool
		hangs  bool
		erase  error
		events []string
		err    error
	}{
		{state: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, events: []string{"record", "stop", "ended", "erase"}},
		{state: protocol.EnclaveState_ENCLAVE_STATE_STOPPED, events: []string{"erase"}},
		{state: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, erase: errErase, events: []string{"record", "stop", "ended", "erase"}, err: errErase},
		{state: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, hangs: true, events: []string{"record", "stop"}, err: ErrEnclaveRemovalPending},
		{state: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, other: true, err: ErrProgramImportChanged},
	} {
		world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
		world.facts.View.State = c.state
		card, err := world.keeper.Card(t.Context(), world.enclaveId)
		if err != nil {
			t.Fatal(err)
		}
		snapshot := ProgramSha256{7}
		var events []string
		lifecycle := &EnclaveLifecycle{
			Store: world.keeper.Store, Keeper: world.keeper,
			RecordStop: func(ctx context.Context, target EnclaveLifecycleTarget, stop EnclaveStopRecord) error {
				if target != card.Target || stop != (EnclaveStopRecord{Cause: EnclaveStopPerson}) {
					t.Fatalf("recorded %+v of %+v", stop, target)
				}
				events = append(events, "record")
				return nil
			},
			RequestStop: func(ctx context.Context, target EnclaveLifecycleTarget) error {
				if target != card.Target {
					t.Fatalf("stopped %+v", target)
				}
				events = append(events, "stop")
				// the provider answers while its machine still ends, which the device sees at its next look, or never
				world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPING
				armed, settings := world.clock.armed(), world.keeper.Store.settings
				go func() {
					world.clock.awaitArmedPast(armed + 1)
					if c.hangs {
						world.clock.Advance(settings.ReplacedEndTimeout)
						return
					}
					world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
					events = append(events, "ended")
					world.clock.Advance(settings.ReadinessPollInterval)
				}()
				return nil
			},
		}
		facts := &programImportFacts{target: card.Target, lifecycle: lifecycle, observation: &programImportObservation{snapshot: snapshot}}
		if c.other {
			facts.target.SidecarId = NewId()
		}
		err = facts.retire(t.Context(), func(ctx context.Context, target EnclaveLifecycleTarget, erased ProgramSha256) error {
			if target != card.Target || erased != snapshot {
				t.Fatalf("erased %x of %+v", erased, target)
			}
			events = append(events, "erase")
			return c.erase
		})
		if !errors.Is(err, c.err) || (c.err == nil) != (err == nil) || !slices.Equal(events, c.events) {
			t.Fatalf("%s: %v, %v", c.state, events, err)
		}
	}
}

func TestProgramImportOwnerReuseAfterRemoval(t *testing.T) {
	p, _ := testProgramImportDefinition(t)
	versions := []*ProgramVersion{{Program: p, EntryId: NewId(), Source: RecordSourceApprover}}
	if err := checkNewImportName(versions, p.Name); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal(err)
	}
	if err := checkNewImportName(versions, p.Name+"-copy"); err != nil {
		t.Fatal(err)
	}
	other := &ProgramVersion{Program: &Program{Kind: ProgramKindPrompt, Name: strings.ToUpper(p.Name)}}
	if err := checkNewImportName([]*ProgramVersion{other}, p.Name); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal(err)
	}
	p.Import.Removed = true
	if err := checkNewImportName(versions, p.Name); !errors.Is(err, ErrProgramImportChanged) {
		t.Fatal(err)
	}
	p.Import.Enclave = ""
	p.Import.Snapshot = ""
	if err := checkNewImportName(versions, p.Name); err != nil {
		t.Fatal(err)
	}
}

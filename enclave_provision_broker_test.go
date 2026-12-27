//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// The room host's own readings: what the server offers, what the member's record says of an end, and what an attempt
// that was never admitted leaves behind. No broker is contacted.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// Nothing is offered by a build on its own: a price list without the line, with an empty one or with a seller this build
// doesn't know offers nothing, and one bad row refuses the whole answer.
func TestEnclaveRoomOffers(t *testing.T) {
	cases := []struct {
		name  string
		list  string
		count int
		bad   bool
	}{
		{name: "no line", list: `{"tiers":[]}`},
		{name: "nothing on sale", list: `{"enclave_offers":[]}`},
		{name: "another seller", list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"later","hour_nano_usd":5}]}`},
		{name: "one room", count: 1, list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"cathedral","hour_nano_usd":120000000,"reserve_nano_usd":7}]}`},
		{name: "two shapes", count: 2, list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"cathedral","hour_nano_usd":1},{"shape_id":"cpu-4","provider":"cathedral","hour_nano_usd":2}]}`},
		{name: "no price", bad: true, list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"cathedral"}]}`},
		{name: "a negative price", bad: true, list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"cathedral","hour_nano_usd":-1}]}`},
		{name: "a null row", bad: true, list: `{"enclave_offers":[null]}`},
		{name: "no shape", bad: true, list: `{"enclave_offers":[{"provider":"cathedral","hour_nano_usd":1}]}`},
		{name: "twice the same", bad: true, list: `{"enclave_offers":[{"shape_id":"cpu-2","provider":"cathedral","hour_nano_usd":1},{"shape_id":"cpu-2","provider":"cathedral","hour_nano_usd":2}]}`},
		{name: "no price list", bad: true, list: `[]`},
	}
	for _, testCase := range cases {
		offers, err := readEnclaveRoomOffers(json.RawMessage(testCase.list))
		if testCase.bad != errors.Is(err, ErrComputeServiceAnswer) || len(offers) != testCase.count {
			t.Errorf("%s: %d offers, %v", testCase.name, len(offers), err)
		}
	}
	offers, err := readEnclaveRoomOffers(json.RawMessage(cases[3].list))
	if err != nil || *offers[0] != (enclaveRoomOffer{ShapeId: "cpu-2", Provider: EnclaveProviderCathedral, HourNanoUsd: 120_000_000, ReserveNanoUsd: 7}) {
		t.Fatalf("the offer reads as %+v, %v", offers, err)
	}
}

// One enclave entry as a reader holds it.
func testEnclaveRecordEntry(t *testing.T, writer Id, body *protocol.EnclaveEntryBody) *RecordReadEntry {
	t.Helper()
	if err := RecordBodyValidate(RecordKindEnclave, body); err != nil {
		t.Fatal(err)
	}
	data, err := proto.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return &RecordReadEntry{
		EntryId: NewId(), State: RecordEntryLive, Body: data,
		Header: &StoredRecordHeader{Header: &protocol.RecordHeader{Kind: uint32(RecordKindEnclave), WriterSidecarId: writer.Bytes()}},
	}
}

// The person's stop stands however the broker words the end, only the member's own devices are believed, and a room's
// word about itself counts for nothing.
func TestEnclaveRecordedStop(t *testing.T) {
	device, room := testConfigId("the sponsor's desktop"), testConfigId("the room")
	target := EnclaveLifecycleTarget{EnclaveId: testConfigId("an enclave"), SidecarId: room, Incarnation: 2}
	body := func(event uint32, cause uint32) *protocol.EnclaveEntryBody {
		return &protocol.EnclaveEntryBody{
			EnclaveId: target.EnclaveId.Bytes(), Incarnation: target.Incarnation, SidecarId: target.SidecarId.Bytes(),
			Role: uint32(protocol.EnclaveRole_ENCLAVE_ROLE_AGENTS), Provider: EnclaveProviderCathedral, Event: event, Cause: cause,
		}
	}
	other := body(enclaveRecordStop, enclaveRecordPerson)
	other.Incarnation = 1
	person := testEnclaveRecordEntry(t, device, body(enclaveRecordStop, enclaveRecordPerson))
	balance := testEnclaveRecordEntry(t, device, body(enclaveRecordStop, enclaveRecordBalance))
	lost := testEnclaveRecordEntry(t, device, body(enclaveRecordLost, enclaveRecordLoss))
	flagged := lost.clone()
	flagged.Flagged = true
	invalid := person.clone()
	invalid.BodyInvalid = true
	cases := []struct {
		name    string
		entries []*RecordReadEntry
		want    EnclaveStopCause
	}{
		{name: "nothing recorded"},
		{name: "the person", entries: []*RecordReadEntry{person}, want: EnclaveStopPerson},
		{name: "the balance", entries: []*RecordReadEntry{balance}, want: EnclaveStopBalance},
		{name: "the newest stands", entries: []*RecordReadEntry{balance, person}, want: EnclaveStopPerson},
		{name: "a loss", entries: []*RecordReadEntry{lost}, want: EnclaveStopLoss},
		{name: "a tainted loss", entries: []*RecordReadEntry{flagged}},
		{name: "an earlier incarnation's", entries: []*RecordReadEntry{testEnclaveRecordEntry(t, device, other)}},
		{name: "the room's own word", entries: []*RecordReadEntry{testEnclaveRecordEntry(t, room, body(enclaveRecordStop, enclaveRecordBalance))}},
		{name: "a stranger's word", entries: []*RecordReadEntry{testEnclaveRecordEntry(t, NewId(), body(enclaveRecordStop, enclaveRecordBalance))}},
		{name: "an invalid body", entries: []*RecordReadEntry{invalid}},
	}
	for _, testCase := range cases {
		stop := enclaveStopOfTarget(testCase.entries, target, func(writer Id) bool { return writer == device || writer == room })
		if stop.Cause != testCase.want {
			t.Errorf("%s: %+v", testCase.name, stop)
		}
	}
}

// A source that answers only what the broker's newest incarnation is.
type testEnclaveIncarnations struct {
	EnclaveProvisionSource
	latest uint64
	err    error
}

func (self *testEnclaveIncarnations) latestIncarnation(ctx context.Context, enclaveId Id) (uint64, error) {
	return self.latest, self.err
}

// A start that this device saved and the broker never took is made under its own number again, one the broker holds, also a
// later one that was never saved, is followed by the next, and anything else is a conflict: no number is ever used for two
// machines.
func TestEnclaveNextIncarnationAfterACutOffStart(t *testing.T) {
	sidecarId := testConfigId("the first room")
	admitted := &EnclaveProvisionState{Incarnation: 4, Step: EnclaveStepRunning, SidecarId: &sidecarId}
	unfinished := &EnclaveProvisionState{Incarnation: 5, Step: EnclaveStepCreate}
	refused := errors.New("the broker can't be reached")
	cases := []struct {
		name   string
		last   *EnclaveProvisionState
		latest uint64
		err    error
		want   uint64
		fails  error
	}{
		{name: "after a stop", last: admitted, latest: 4, want: 5},
		{name: "after a stop, unasked", last: admitted, err: refused, want: 5},
		{name: "never taken", last: unfinished, latest: 4, want: 5},
		{name: "taken", last: unfinished, latest: 5, want: 6},
		{name: "behind", last: unfinished, latest: 3, fails: ErrEnclaveSettingsConflict},
		{name: "ahead", last: unfinished, latest: 6, want: 7},
		{name: "unknown", last: unfinished, err: refused, fails: refused},
	}
	for _, testCase := range cases {
		source := &testEnclaveIncarnations{latest: testCase.latest, err: testCase.err}
		launcher := &EnclaveLauncher{host: &EnclaveProvisioner{EnclaveProvisionSource: source}}
		file := &EnclaveSettingsFile{Incarnations: []*EnclaveProvisionState{admitted, testCase.last}}
		next, err := launcher.nextIncarnation(t.Context(), file)
		if next != testCase.want || !errors.Is(err, testCase.fails) {
			t.Errorf("%s: %d, %v", testCase.name, next, err)
		}
	}
}

// What a removal names after an attempt that was never admitted: that attempt, as the last sidecar that was, or as the
// enclave itself where none ever was.
func TestEnclaveRemovalAfterAnUnadmittedStart(t *testing.T) {
	settings := DefaultEnclaveSettings()
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	sidecarId := testConfigId("the admitted room")
	first := file.Incarnations[0]
	first.SidecarId = &sidecarId
	if enclaveUnfinished(file) || enclaveLastAdmitted(file) != first {
		t.Fatal("a running room reads as unfinished")
	}
	want, _, err := enclaveRemovalSubject(file, settings)
	if err != nil || want.SidecarId != sidecarId {
		t.Fatalf("the running room: %+v, %v", want, err)
	}
	_, fields := testEnclaveBootstrap(t)
	fields.Incarnation = first.Incarnation + 1
	bootstrap, err := NewEnclaveBootstrap(fields, settings.Formats)
	if err != nil {
		t.Fatal(err)
	}
	file.Incarnations = append(file.Incarnations, &EnclaveProvisionState{Incarnation: first.Incarnation + 1, Step: EnclaveStepCreate, Bootstrap: bootstrap})
	if _, _, err := enclaveAdmittedTarget(file, settings); !errors.Is(err, ErrEnclaveSettingsUnavailable) {
		t.Fatalf("an unadmitted attempt has a target: %v", err)
	}
	want.Incarnation++
	got, _, err := enclaveRemovalSubject(file, settings)
	if err != nil || got != want || !enclaveUnfinished(file) {
		t.Fatalf("after an unadmitted start: %+v, %v", got, err)
	}
	if plan, err := enclaveRemovalPlan(file, settings); err != nil || plan.Action.GetEnclave().GetIncarnation() != want.Incarnation {
		t.Fatalf("the removal's action: %v, %v", plan, err)
	}
	file.Incarnations = file.Incarnations[1:]
	want.SidecarId = file.EnclaveId
	if got, _, err := enclaveRemovalSubject(file, settings); err != nil || got != want || enclaveLastAdmitted(file) != nil {
		t.Fatalf("no room was ever admitted: %+v, %v", got, err)
	}
}

// A room whose machine the person stopped still holds its admission, which the keeper's device takes back without
// starting anything.
func TestEnclaveStoppedRoomIsRevoked(t *testing.T) {
	world := newTestKeeperWorld(t, false, EnclaveProviderCathedral)
	world.facts.View.State = protocol.EnclaveState_ENCLAVE_STATE_STOPPED
	world.facts.Stop = EnclaveStopRecord{Cause: EnclaveStopPerson}
	for range 2 {
		card, err := world.keeper.Housekeep(t.Context(), world.enclaveId)
		if err != nil || card.Running || len(world.effects) != 1 || world.effects[0] != "revoke" {
			t.Fatalf("a stopped room: %+v, %v, %v", card, world.effects, err)
		}
	}
}

// A room's session identity: the sponsor's settings at Cathedral need no attestation and may hold none, a provider that
// gives evidence still needs its own, and nothing a room lacks makes it verified.
func TestSshRoomWithoutReports(t *testing.T) {
	bootstrap, args := testEnclaveBootstrap(t)
	keys, _ := testEnclaveKeys(t)
	limits := DefaultEnclaveFormatSettings()
	room := &sshEnclaveInstance{
		id: args.EnclaveId, network: args.NetworkId, device: testConfigId("the room"), incarnation: args.Incarnation,
		bootstrap: bootstrap, keys: keys, room: true,
	}
	if _, err := room.check(limits); err != nil {
		t.Fatalf("a room: %v", err)
	}
	for name, change := range map[string]func(*sshEnclaveInstance){
		"no room":             func(host *sshEnclaveInstance) { host.room = false },
		"an attestation":      func(host *sshEnclaveInstance) { host.result = &protocol.AttestationResult{} },
		"no keys":             func(host *sshEnclaveInstance) { host.keys = nil },
		"another incarnation": func(host *sshEnclaveInstance) { host.incarnation += 1 },
		"another enclave":     func(host *sshEnclaveInstance) { host.id = NewId() },
		"another network":     func(host *sshEnclaveInstance) { host.network = NewId() },
	} {
		host := *room
		change(&host)
		if _, err := host.check(limits); !errors.Is(err, ErrEnclaveEvidenceInvalid) {
			t.Errorf("%s passes: %v", name, err)
		}
	}
	verifier := &EnclaveVerifier{}
	if err := verifier.verifySshSession(t.Context(), room, make([]byte, 32), []byte{1}, nil); !errors.Is(err, ErrEnclaveEvidenceInvalid) {
		t.Fatalf("a room's session verified: %v", err)
	}
}

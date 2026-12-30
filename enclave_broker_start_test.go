//go:build !ios_extension && !sidecar_http && (!js || sidecar_page)

// Starts of a cloud computer: the number a next incarnation takes, what an attempt that was never admitted leaves behind,
// and the revocation of one that ended. No broker is contacted.

package sidecar

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A source that answers only what the broker's newest incarnation is.
type testEnclaveIncarnations struct {
	EnclaveProvisionSource
	latest uint64
	err    error
}

func (self *testEnclaveIncarnations) LatestIncarnation(ctx context.Context, enclaveId Id) (uint64, error) {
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

// §11.11, owner decision 1505: a start with no approval of its own is a person's press on a device that may approve for
// them, or the keeper's that the settings file names, and that one only for the network's mail indexer. Anything else
// about the start that isn't the reviewed one refuses it.
func TestEnclaveStartWithNoApprovalOfItsOwn(t *testing.T) {
	type attempt struct {
		device Id
		target EnclaveLifecycleTarget
		review EnclaveLaunchReview
		mode   uint32
		key    [sha256.Size]byte
	}
	world := newTestEnclaveStoreWorld()
	world.vault.writer = world.phone
	file, _, _ := testEnclaveSettingsFile(t, EnclaveStepRunning)
	file.Keeper = &world.phone
	store := world.storeOf(t, world.phone)
	read, err := store.Read(t.Context(), file.EnclaveId)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Write(t.Context(), read, file); err != nil {
		t.Fatal(err)
	}
	incarnation := file.Incarnations[0].Incarnation
	for name, each := range map[string]struct {
		change  func(*attempt)
		allowed bool
	}{
		"the person":                       {allowed: true},
		"the person, on another of theirs": {allowed: true, change: func(a *attempt) { a.device, a.review.DeviceId = world.laptop, world.laptop }},
		"the indexer's keeper":             {allowed: true, change: func(a *attempt) { a.mode, a.review.Role = EnclaveStartKeeper, "indexer" }},
		"a start past one that never ran":  {allowed: true, change: func(a *attempt) { a.review.Incarnation += 1 }},
		"the keeper of an agents' enclave": {change: func(a *attempt) { a.mode = EnclaveStartKeeper }},
		"a device that is not the keeper": {change: func(a *attempt) {
			a.mode, a.review.Role, a.device, a.review.DeviceId = EnclaveStartKeeper, "indexer", world.laptop, world.laptop
		}},
		"the enclave itself":              {change: func(a *attempt) { a.device, a.review.DeviceId = world.enclave, world.enclave }},
		"another member's device":         {change: func(a *attempt) { a.device, a.review.DeviceId = world.other, world.other }},
		"a review made on another device": {change: func(a *attempt) { a.review.DeviceId = world.laptop }},
		"another member's review":         {change: func(a *attempt) { a.review.MemberId = NewId() }},
		"no kind of start":                {change: func(a *attempt) { a.mode = 0 }},
		"an unknown kind of start":        {change: func(a *attempt) { a.mode = 7 }},
		"no bootstrap":                    {change: func(a *attempt) { a.key = [sha256.Size]byte{} }},
		"another enclave's review":        {change: func(a *attempt) { a.review.EnclaveId = NewEnclaveId() }},
		"the incarnation that runs":       {change: func(a *attempt) { a.review.Incarnation -= 1 }},
		"no enclave":                      {change: func(a *attempt) { a.target.EnclaveId, a.review.EnclaveId = Id{}, Id{} }},
		"an enclave that was never saved": {change: func(a *attempt) {
			a.target.EnclaveId = testConfigId("unsaved")
			a.review.EnclaveId = a.target.EnclaveId
		}},
		"a machine of the person's own":     {change: func(a *attempt) { a.review.Provider = EnclaveProviderGcp }},
		"a label that no machine there has": {change: func(a *attempt) { a.review.Label = "AP" }},
	} {
		start := &attempt{device: world.phone, mode: EnclaveStartPerson, key: sha256.Sum256([]byte("the bootstrap")),
			target: EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, SidecarId: world.enclave, Incarnation: incarnation},
			review: EnclaveLaunchReview{EnclaveId: file.EnclaveId, Incarnation: incarnation + 1, Role: "agents", Provider: EnclaveProviderCathedral,
				MemberId: world.member, DeviceId: world.phone}}
		if each.change != nil {
			each.change(start)
		}
		source := &enclaveBrokerSource{store: world.storeOf(t, start.device)}
		err := source.AuthorizeEnclaveStart(t.Context(), start.target, start.review, start.mode, start.key)
		if each.allowed != (err == nil) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// a file that another member's device wrote above the member's own names no keeper
	world.vault.writer = world.other
	path := EnclaveSettingsPath(file.EnclaveId)
	versions := world.vault.paths[path]
	world.vault.put(path, world.other, versions[len(versions)-1].data)
	source := &enclaveBrokerSource{store: world.storeOf(t, world.phone)}
	if err := source.AuthorizeEnclaveStart(t.Context(), EnclaveLifecycleTarget{EnclaveId: file.EnclaveId, SidecarId: world.enclave, Incarnation: incarnation},
		EnclaveLaunchReview{EnclaveId: file.EnclaveId, Incarnation: incarnation + 1, Role: "agents", Provider: EnclaveProviderCathedral, MemberId: world.member, DeviceId: world.phone},
		EnclaveStartPerson, sha256.Sum256([]byte("the bootstrap"))); !errors.Is(err, ErrSidecarGateDenied) {
		t.Errorf("a file with a stranger's version above it: %v", err)
	}
}

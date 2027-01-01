//go:build !ios_extension && !sidecar_http && !js

// A member's files past the versions a removed device wrote, however many: the notes and settings are never locked by
// them, no read does more than its bound, a setting that limits something never falls to its default while a stricter
// version may stand unread, and the person's answer ends that for good.

package sidecar

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The phone's versions over the laptop's one, the phone removed, and the store as the laptop reads it.
func newTestRemovedPhoneWorld(t *testing.T, strict string, loose string, looseCount int) *testMemberConfigWorld {
	t.Helper()
	world := newTestMemberConfigWorld(t)
	world.vault.put(world.laptop, []byte(strict))
	for range looseCount {
		world.vault.put(world.phone, []byte(loose))
	}
	world.vault.writer = world.laptop
	world.authority.consented[world.phone], world.authority.approvalCapable[world.phone] = false, false
	world.store = world.storeOf(t, world.laptop)
	return world
}

// One version past the old limit, and thousands: the laptop's own version is found, in one read or in a few, each of
// them bounded, and from then on a read asks for the newest version and the one that counts.
func TestMemberFileIsReadPastARemovedDevicesVersions(t *testing.T) {
	for _, looseCount := range []int{1, 33, 3000} {
		world := newTestRemovedPhoneWorld(t, `{"version":1,"models":{"tee_only":true}}`, `{"version":1}`, looseCount)
		bound := world.settings.ConfigReadVersionMaxCount
		readCount := 0
		for {
			before := world.vault.roundCount
			read, err := world.store.Read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			readCount += 1
			// the newest version again, the bound's, each with its bytes since a removed device's settings still say
			// something (owner decision 1135), and the bytes of the one that counts
			if rounds := world.vault.roundCount - before; 2*bound+2 < rounds {
				t.Fatalf("read %d over %d versions took %d rounds", readCount, looseCount, rounds)
			}
			if read.Source == MemberHarnessConfigSourceFile {
				if read.Version != 1 || len(read.PassedOver) != looseCount || read.OlderBelow != 0 {
					t.Fatalf("over %d versions read version %d past %d", looseCount, read.Version, len(read.PassedOver))
				}
				break
			}
			if read.Source != MemberHarnessConfigSourceNotReadToEnd || read.Bytes() != nil || looseCount < readCount*bound {
				t.Fatalf("read %d over %d versions: %+v", readCount, looseCount, read)
			}
		}
		if want := looseCount/bound + 1; readCount != want {
			t.Errorf("%d reads over %d versions, not %d", readCount, looseCount, want)
		}
		before := world.vault.roundCount
		if read, err := world.store.Read(t.Context()); err != nil || read.Version != 1 {
			t.Fatalf("the read after: %+v, %v", read, err)
		}
		if rounds := world.vault.roundCount - before; rounds != 1 {
			t.Errorf("a read of a file nobody changed took %d rounds", rounds)
		}
		// one alarm for the phone, naming its newest version, not one a version
		if len(world.alarms) != 1 || *world.alarms[0].SidecarId != world.phone {
			t.Errorf("%d alarms over %d versions", len(world.alarms), looseCount)
		}
		t.Logf("%d versions: %d reads, %d rounds", looseCount, readCount, before)
	}
}

// A file whose newest version counts takes two rounds however long its history is.
func TestMemberFileReadAsksForTheNewestVersionAlone(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	for range 1200 {
		world.vault.put(world.laptop, []byte(`{"version":1}`))
	}
	if read, err := world.store.Read(t.Context()); err != nil || read.Version != 1200 {
		t.Fatalf("read %+v, %v", read, err)
	}
	if world.vault.roundCount != 2 {
		t.Errorf("%d rounds", world.vault.roundCount)
	}
}

// No version signed before every device that counts now was admitted can be one of theirs, so a new laptop's first read
// ends there and doesn't walk the old phone's years.
func TestMemberFileWalkEndsBeforeTheFirstAdmission(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	for i := range 3000 {
		world.vault.authVersion = uint64(1 + i/100)
		world.vault.put(world.phone, []byte(`{"version":1}`))
	}
	tablet := testConfigId("harness tablet")
	world.authority.members[tablet], world.authority.consented[tablet] = world.member, true
	// the laptop and the read-only device stand from 28, the tablet from 30: the earliest of them counts
	world.authority.admittedAt = map[Id]uint64{world.phone: 1, world.laptop: 28, world.readOnly: 29, tablet: 30}
	world.authority.consented[world.phone] = false
	world.store = world.storeOf(t, world.laptop)
	read, err := world.store.Read(t.Context())
	if err != nil || read.Source != MemberHarnessConfigSourceNotReadToEnd {
		t.Fatalf("the first read: %+v, %v", read, err)
	}
	read, err = world.store.Read(t.Context())
	if err != nil || read.Source != MemberHarnessConfigSourceMissing || read.OlderBelow != 0 {
		t.Fatalf("the second read: %+v, %v", read, err)
	}
	// pins 30, 29 and 28, a hundred versions each, and the first version below them
	if len(read.PassedOver) != 301 {
		t.Errorf("passed over %d versions", len(read.PassedOver))
	}

	// a version one of them wrote at its own admission's pin is found
	world = newTestMemberConfigWorld(t)
	world.vault.authVersion = 27
	world.vault.put(world.phone, []byte(`{"version":1}`))
	world.vault.authVersion = 28
	kept := world.vault.put(world.laptop, []byte(`{"version":1,"models":{"tee_only":true}}`))
	world.vault.put(world.phone, []byte(`{"version":1}`))
	world.authority.admittedAt = map[Id]uint64{world.phone: 1, world.laptop: 28, world.readOnly: 29}
	world.authority.consented[world.phone] = false
	world.store = world.storeOf(t, world.laptop)
	if read, err := world.store.Read(t.Context()); err != nil || read.Version != kept {
		t.Fatalf("the laptop's version at its admission: %+v, %v", read, err)
	}

	// a tablet whose suspension is lifted later counts from its own admission, long before: what it wrote below the
	// earlier end is found
	world = newTestMemberConfigWorld(t)
	world.authority.members[tablet] = world.member
	world.vault.authVersion = 5
	lifted := world.vault.put(tablet, []byte(`{"version":1,"models":{"tee_only":true}}`))
	world.vault.authVersion = 6
	world.vault.put(world.phone, []byte(`{"version":1}`))
	world.vault.put(world.phone, []byte(`{"version":1}`))
	world.authority.admittedAt = map[Id]uint64{world.phone: 1, tablet: 3, world.laptop: 28, world.readOnly: 29}
	world.authority.consented[world.phone] = false
	world.store = world.storeOf(t, world.laptop)
	if read, err := world.store.Read(t.Context()); err != nil || read.Source != MemberHarnessConfigSourceMissing || len(read.PassedOver) != 1 {
		t.Fatalf("with the tablet suspended: %+v, %v", read, err)
	}
	world.authority.consented[tablet] = true
	if read, err := world.store.Read(t.Context()); err != nil || read.Version != lifted {
		t.Fatalf("the tablet's version once its suspension is lifted: %+v, %v", read, err)
	}
}

// The position a verified state gives is the earliest admission among the devices that count, and a device admitted a
// second time stands from the second: before it the device was paired and had no right to write to the vault.
func TestMemberConfigWritersStandFromTheirAdmission(t *testing.T) {
	net := newTestConfigNet(t)
	vaultId := testConfigId("owner vault")
	net.mustPost(net.owner, bridge.SignedType_SIGNED_REPO_CREATE, &protocol.RepoCreate{Header: net.header(), RepoId: vaultId.Bytes(), Kind: protocol.RepoKind_REPO_KIND_VAULT})
	since := func() uint64 {
		t.Helper()
		authority, err := NewMemberHarnessConfigAuthority(net.log.State())
		if err != nil {
			t.Fatal(err)
		}
		return authority.(memberHarnessConfigAdmissions).ConfigWritersSince(net.ownerMemberId)
	}
	laptop := net.device("owner laptop", net.ownerMemberId)
	net.admitDevice(net.owner, laptop, 0)
	ownerSince := net.log.State().SidecarRow(net.owner.sidecarId).GetAdmittedAt()
	if got := since(); got != ownerSince {
		t.Fatalf("since %d with the owner's device from %d", got, ownerSince)
	}

	phone := net.admitPaired("owner phone")
	pairedAt := net.n
	acl, err := net.log.State().Acl()
	if err != nil {
		t.Fatal(err)
	}
	rights := acl.EvsAccess(AclSidecarSubject(phone.sidecarId), vaultId, AclTokenAudienceEvs, time.UnixMilli(net.timeMs)).Rights
	if rights.Has(AclEvsWrite) {
		t.Fatal("a paired device writes to the vault")
	}
	// a paired device joins in full by its network's join, for which a store indexer stands a moment
	store := net.device("owner store", net.ownerMemberId)
	net.admitDevice(net.owner, store, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, storeIndexerStatement(net, store, testConfigSealKey(3)))
	net.admitDevice(net.owner, phone, 0)
	net.mustPost(net.owner, bridge.SignedType_SIGNED_INDEXER_SET, net.indexerSet(store, protocol.IndexerScope_INDEXER_SCOPE_NETWORK, true))
	net.mustPost(net.owner, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(store, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	again := net.log.State().SidecarRow(phone.sidecarId).GetAdmittedAt()
	if again <= pairedAt {
		t.Fatalf("admitted again at %d, paired at %d", again, pairedAt)
	}
	authority, err := NewMemberHarnessConfigAuthority(net.log.State())
	if err != nil {
		t.Fatal(err)
	}
	if !authority.ConfigWriter(phone.sidecarId, net.ownerMemberId) {
		t.Fatal("the device admitted again does not count")
	}
	if got := since(); got != ownerSince {
		t.Errorf("since %d after the second admission, not %d", got, ownerSince)
	}
	// alone, it stands from the second admission, below which it wrote nothing here
	net.mustPost(laptop, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(net.owner, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	net.mustPost(phone, bridge.SignedType_SIGNED_SIDECAR_REVOKE, net.revocation(laptop, bridge.SidecarRevokeReason_SIDECAR_REVOKE_REASON_LOST))
	if got := since(); got != again {
		t.Errorf("since %d with the device admitted again alone, not %d", got, again)
	}
}

// Thousands of loose versions over a strict one: until the strict one is read or the person answers, no model may run,
// decisions are asked for and the long cache is off. A write goes through all the same, answers what it says and nothing
// else, and neither a restart nor the older versions bring an answered question back.
func TestMemberSettingsStayStrictWhileVersionsAreUnread(t *testing.T) {
	strict := `{"version":1,"approvals":{"mode":"ask"},"models":{"tee_only":true},"harness":{"cache_longer":"off"}}`
	world := newTestRemovedPhoneWorld(t, strict, `{"version":1,"approvals":{"mode":"auto"},"models":{"allow":["*"]}}`, 3000)
	check := func(label string, isModelsAnswered bool, mode string, isModeAnswered bool) *MemberHarnessConfigRead {
		t.Helper()
		config, err := world.store.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if models := readHarnessModelsKey(config, world.settings, world.infer); models.Unreadable == isModelsAnswered || models.ToConfirm == isModelsAnswered ||
			!isModelsAnswered && (models.Gap != MemberHarnessConfigGapUnreadable || models.Reason == "") {
			t.Fatalf("%s: models %+v", label, models)
		}
		if got, err := safetyApprovalMode(config); err != nil || got != mode || (config.unconfirmed(harnessApprovalsKey) == nil) != isModeAnswered {
			t.Fatalf("%s: approvals %s, %v", label, got, err)
		}
		if got := harnessCacheLongerMode(config); got != HarnessCacheLongerOff {
			t.Fatalf("%s: the long cache is %s", label, got)
		}
		return config
	}
	check("before a write", false, safetyApprovalModeAsk, false)

	// the person opens the mail alone, which says nothing of the models
	written, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, testMemberConfigConfirmed, func(key *HarnessModelsKey) error {
		key.SignInMail = HarnessSignInMailAllow
		return nil
	})
	if err != nil || written.SignInMail != HarnessSignInMailAllow {
		t.Fatalf("a write over versions nobody read: %+v, %v", written, err)
	}
	config := check("after the mail", false, safetyApprovalModeAsk, false)
	if config.OlderBelow != 0 || config.WriterSidecarId != world.laptop {
		t.Fatalf("the file as written: %+v", config)
	}
	if mail, _ := config.Key("models", "sign_in_mail"); string(mail) != `"allow"` {
		t.Fatalf("the mail the person opened is %s", mail)
	}
	// then what the models wait for, one value changed and the others kept as shown
	answers := &MemberHarnessConfigUpdateArgs{Origin: SidecarActConfirmed, Answers: []string{"models.allow", "models.egress", "models.residency", "models.tee_only", "models.tiers"}}
	if _, err := SetHarnessModelsKey(t.Context(), world.store, world.settings, world.infer, answers, func(key *HarnessModelsKey) error {
		key.TeeOnly = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check("after the models", true, safetyApprovalModeAsk, false)
	// ask, which is what counts already, is an answer all the same
	writeCount := world.vault.writeCount
	if _, err := world.store.Update(t.Context(), testMemberConfigConfirmed, safetyApprovalModeChange(safetyApprovalModeAsk, world.store.turnsApprovalsOn)); err != nil {
		t.Fatal(err)
	}
	if world.vault.writeCount != writeCount+1 {
		t.Fatal("the answer was not written")
	}
	check("after the approvals", true, safetyApprovalModeAsk, true)
	if _, err := world.store.Update(t.Context(), testMemberConfigConfirmed, safetyApprovalModeChange(safetyApprovalModeAuto, world.store.turnsApprovalsOn)); err != nil {
		t.Fatal(err)
	}
	world.store = world.storeOf(t, world.laptop)
	check("after a restart", true, safetyApprovalModeAuto, true)
}

// The memory of a laptop under looseCount versions of a phone that was removed, and the laptop's store of it.
func newTestMemoryUnderVersions(t *testing.T, looseCount int) (*testMemberConfigWorld, *harnessMemoryStore, HarnessMemoryEntry) {
	t.Helper()
	old := HarnessMemoryEntry{Id: NewId(), Run: NewId(), Source: "human", Kind: harnessMemoryPreference, Text: "short answers"}
	data, err := json.Marshal(map[string]any{"version": 1, "memory": &HarnessMemory{Entries: []HarnessMemoryEntry{old}}})
	if err != nil {
		t.Fatal(err)
	}
	world := newTestRemovedPhoneWorld(t, string(data), `{"version":1}`, looseCount)
	return world, newTestHarnessMemoryStore(t, world), old
}

// The store of the memory in a world's vault.
func newTestHarnessMemoryStore(t *testing.T, world *testMemberConfigWorld) *harnessMemoryStore {
	t.Helper()
	place, _, err := world.store.place()
	if err != nil || place == nil {
		t.Fatal(err)
	}
	place.vault = &harnessMemoryVault{data: world.vault}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &harnessMemoryStore{store: world.store, place: place, redactor: redactor,
		project: func(text []byte) ([]byte, int, error) { return text, 0, nil },
		current: func(ctx context.Context, storage *harnessMemoryStore) (*MemberHarnessConfigRead, error) {
			return storage.store.readFileAt(ctx, storage.place, harnessMemoryPath)
		},
		write: func(ctx context.Context, storage *harnessMemoryStore, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
			return storage.store.updateFileAt(ctx, storage.place, harnessMemoryPath, nil, change, nil)
		},
	}
}

// The store's memory below a version, or as it is now for 0.
func readTestMemory(t *testing.T, store *harnessMemoryStore, below uint64) *HarnessMemory {
	t.Helper()
	read, err := store.store.readFileBelow(t.Context(), store.place, harnessMemoryPath, below)
	if err != nil {
		t.Fatal(err)
	}
	memory, err := store.read(read)
	if err != nil {
		t.Fatal(err)
	}
	return memory
}

func newTestMemoryNote(text string) HarnessMemoryEntry {
	return HarnessMemoryEntry{Id: NewId(), Run: NewId(), Source: "human", Kind: harnessMemoryPreference, Text: text}
}

func testMemoryIds(memory *HarnessMemory) []Id {
	ids := []Id{}
	for _, entry := range memory.Entries {
		ids = append(ids, entry.Id)
	}
	return ids
}

// The person's own edit goes on at once over versions nobody read, and the notes they had before are still there to
// read.
func TestHarnessMemoryEditGoesOnOverUnreadVersions(t *testing.T) {
	world, store, old := newTestMemoryUnderVersions(t, 700)
	disabled := true
	if _, err := store.edit(t.Context(), &HarnessMemoryEdit{Vault: world.vaultId, Disable: &disabled}, DefaultHarnessSettings()); err != nil {
		t.Fatalf("an edit over versions nobody read: %v", err)
	}
	memory := readTestMemory(t, store, 0)
	if !memory.Disabled || len(memory.Entries) != 0 || memory.OlderBelow == 0 {
		t.Fatalf("the notes after the edit: %+v", memory)
	}
	// 700 versions, 256 of them read before the edit: the rest take two more reads
	older := readTestMemory(t, store, memory.OlderBelow)
	if len(older.Entries) != 0 || older.OlderBelow == 0 {
		t.Fatalf("the first read below: %+v", older)
	}
	older = readTestMemory(t, store, memory.OlderBelow)
	if ids := testMemoryIds(older); !slices.Equal(ids, []Id{old.Id}) || older.OlderBelow != 0 {
		t.Fatalf("the notes from before: %+v", older)
	}
	// and reading them changed nothing of the memory in use
	if memory = readTestMemory(t, store, 0); !memory.Disabled || len(memory.Entries) != 0 {
		t.Fatalf("the notes after reading the older ones: %+v", memory)
	}
}

// Memory that the person turned off on a device stays off once that device is removed (owner decision 1135), until they
// turn it on: also where no version counts, as after a restore. What counts is the last word of each device, so one that
// turned it on again leaves it on. Where the newest version's bytes are gone memory is off too, and an older one's say
// nothing.
func TestHarnessMemoryStaysOffAfterItsDeviceIsRemoved(t *testing.T) {
	const on, off = `{"version":1,"memory":{"disabled":false,"entries":[]}}`, `{"version":1,"memory":{"disabled":true,"entries":[]}}`
	for _, row := range []struct {
		name     string
		versions []string
		gone     uint64
		isOff    bool
	}{
		{name: "on", versions: []string{on}},
		{name: "off", versions: []string{on, off}, isOff: true},
		{name: "off and on again", versions: []string{off, on}},
		{name: "the newest is gone", versions: []string{on, on}, gone: 2, isOff: true},
		{name: "an older one is gone", versions: []string{off, on}, gone: 1},
		{name: "one that doesn't read", versions: []string{on, `{"version":1,"memory":7}`}, isOff: true},
	} {
		for _, isCounted := range []bool{false, true} {
			world := newTestMemberConfigWorld(t)
			entries, below := 0, uint64(0)
			if isCounted {
				entries, below = 1, 1
				world.vault.put(world.laptop, fmt.Appendf(nil, `{"version":1,"memory":{"disabled":false,"entries":[{"id":"%s","run":"%s","source":"human","kind":"preference","text":"short answers"}]}}`, NewId(), NewId()))
			}
			for _, version := range row.versions {
				world.vault.put(world.phone, []byte(version))
			}
			if row.gone != 0 {
				world.vault.gone = map[uint64]error{below + row.gone: ErrEvsCollected}
			}
			world.vault.writer = world.laptop
			world.authority.consented[world.phone], world.authority.approvalCapable[world.phone] = false, false
			world.store = world.storeOf(t, world.laptop)
			store := newTestHarnessMemoryStore(t, world)
			if memory := readTestMemory(t, store, 0); memory.Disabled != row.isOff || len(memory.Entries) != entries {
				t.Errorf("%s, a version that counts %t: %+v", row.name, isCounted, memory)
				continue
			}
			if !row.isOff {
				continue
			}
			note := newTestMemoryNote("use the sample file")
			if err := store.append(t.Context(), world.vaultId, []HarnessMemoryEntry{note}, DefaultHarnessSettings()); !errors.Is(err, ErrHarnessConfigRefused) || world.vault.writeCount != 0 {
				t.Errorf("%s: a note while memory is off: %v, %d writes", row.name, err, world.vault.writeCount)
			}
			isOff, memory := false, readTestMemory(t, store, 0)
			memory, err := store.edit(t.Context(), &HarnessMemoryEdit{Vault: memory.Vault, Version: memory.Version, Disable: &isOff}, DefaultHarnessSettings())
			if err != nil || memory.Disabled || readTestMemory(t, store, 0).Disabled {
				t.Errorf("%s: turning memory on: %+v, %v", row.name, memory, err)
			}
			if err := store.append(t.Context(), world.vaultId, []HarnessMemoryEntry{note}, DefaultHarnessSettings()); err != nil {
				t.Errorf("%s: a note once memory is on: %v", row.name, err)
			}
			// the removed device's last word is heard once: what the person said since stands above it
			if memory := readTestMemory(t, store, 0); memory.Disabled || len(memory.Entries) != entries+1 {
				t.Errorf("%s: the memory after the note: %+v", row.name, memory)
			}
		}
	}
}

// The notes of a phone that wrote many versions are read past with the bytes of its newest alone.
func TestHarnessMemoryReadsOneVersionOfARemovedDevice(t *testing.T) {
	world, store, old := newTestMemoryUnderVersions(t, 33)
	world.vault.put(world.phone, []byte(`{"version":1,"memory":{"disabled":true,"entries":[]}}`))
	before := world.vault.roundCount
	if memory := readTestMemory(t, store, 0); !memory.Disabled || !slices.Equal(testMemoryIds(memory), []Id{old.Id}) {
		t.Fatalf("the memory under 34 versions: %+v", memory)
	}
	// the newest version, a round of the history for each other one, and the bytes of the phone's newest and the laptop's
	if rounds := world.vault.roundCount - before; 34+3 < rounds {
		t.Errorf("reading past 34 versions took %d rounds", rounds)
	}
	before = world.vault.roundCount
	if memory := readTestMemory(t, store, 0); !memory.Disabled || world.vault.roundCount-before != 1 {
		t.Errorf("a read of a memory nobody changed: %+v, %d rounds", memory, world.vault.roundCount-before)
	}
}

// A run's own note never starts the memory again over versions that weren't read: each try reads on, nothing is
// written, and the one that finds the person's memory writes into it. So too where a writer that doesn't count, an
// enclave, writes a version between every two tries.
func TestHarnessMemoryNoteWaitsForUnreadVersions(t *testing.T) {
	for _, enclaveWrites := range []bool{false, true} {
		world, store, old := newTestMemoryUnderVersions(t, 600)
		settings := DefaultHarnessSettings()
		// one read a try
		settings.MemoryReadTime = 0
		note := newTestMemoryNote("use the sample file")
		tryCount := 0
		for {
			tryCount += 1
			err := store.append(t.Context(), world.vaultId, []HarnessMemoryEntry{note}, settings)
			if err == nil {
				break
			}
			if !errors.Is(err, errHarnessMemoryNotRead) || world.vault.writeCount != 0 {
				t.Fatalf("enclave %t, try %d: %v, %d writes", enclaveWrites, tryCount, err, world.vault.writeCount)
			}
			if 3 <= tryCount {
				t.Fatalf("enclave %t: the memory is not found in %d tries", enclaveWrites, tryCount)
			}
			if enclaveWrites {
				world.vault.put(world.enclave, []byte(`{"version":1}`))
			}
		}
		if tryCount != 3 || world.vault.writeCount != 1 {
			t.Errorf("enclave %t: %d tries, %d writes", enclaveWrites, tryCount, world.vault.writeCount)
		}
		memory := readTestMemory(t, store, 0)
		if ids := testMemoryIds(memory); !slices.Equal(ids, []Id{note.Id, old.Id}) || memory.OlderBelow != 0 {
			t.Errorf("enclave %t: the memory after the note: %+v", enclaveWrites, memory)
		}
	}
}

// Within its time a note's write reads on by itself, and it gives up where evs says nothing more.
func TestHarnessMemoryNoteReadsOnWithinItsTime(t *testing.T) {
	world, store, old := newTestMemoryUnderVersions(t, 3000)
	settings := DefaultHarnessSettings()
	// what is read within the time is counted here, not how fast this machine reads it
	settings.MemoryReadTime = time.Hour
	note := newTestMemoryNote("use the sample file")
	if err := store.append(t.Context(), world.vaultId, []HarnessMemoryEntry{note}, settings); err != nil {
		t.Fatal(err)
	}
	if ids := testMemoryIds(readTestMemory(t, store, 0)); !slices.Equal(ids, []Id{note.Id, old.Id}) || world.vault.writeCount != 1 {
		t.Errorf("the memory after the note: %v, %d writes", ids, world.vault.writeCount)
	}

	world, store, _ = newTestMemoryUnderVersions(t, 600)
	readCount := 0
	current := store.current
	store.current = func(ctx context.Context, storage *harnessMemoryStore) (*MemberHarnessConfigRead, error) {
		readCount += 1
		world.vault.isBelowUnknown = true
		return current(ctx, storage)
	}
	if err := store.append(t.Context(), world.vaultId, []HarnessMemoryEntry{note}, settings); !errors.Is(err, errHarnessMemoryNotRead) {
		t.Fatalf("a note while evs says nothing more: %v", err)
	}
	if readCount != 2 || world.vault.writeCount != 0 {
		t.Errorf("%d reads, %d writes", readCount, world.vault.writeCount)
	}
}

// What a prompt's end says isn't stored (decision 1189): the id says why, and the count holds what an earlier prompt
// left. A note whose write was lost on its way back is written once, and memory the person turned off keeps nothing.
func TestHarnessRunSaysWhichNotesArentStored(t *testing.T) {
	world, store, old := newTestMemoryUnderVersions(t, 600)
	settings := DefaultHarnessSettings()
	settings.MemoryReadTime = 0
	agent := &harnessAgent{harness: &Harness{settings: settings, clock: newHarnessTestClock()}, lifeCtx: t.Context(),
		memory: harnessMemoryPrompt{vault: world.vaultId}}
	says := func() string {
		event := NewHarnessAgentEndEvent(nil, false)
		if notStored := agent.notesNotStored(); notStored != nil {
			event.SetField(harnessNotesNotStoredMember, notStored)
		}
		if notStored := event.NotesNotStored(); notStored != nil {
			return fmt.Sprint(notStored.Id, " ", notStored.Count)
		}
		return ""
	}
	if got := says(); got != "" {
		t.Errorf("before any note: %q", got)
	}
	first, second := newTestMemoryNote("use the sample file"), newTestMemoryNote("metric units")
	agent.storeMemory(t.Context(), store, []HarnessMemoryEntry{first})
	if got := says(); got != "memory_not_read 1" {
		t.Errorf("over versions that weren't read: %q", got)
	}
	write := store.write
	lost := errors.New("the answer was lost")
	store.write = func(ctx context.Context, storage *harnessMemoryStore, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
		if _, err := write(ctx, storage, change); err != nil {
			return nil, err
		}
		return nil, lost
	}
	settings.MemoryReadTime = time.Minute
	agent.storeMemory(t.Context(), store, []HarnessMemoryEntry{second})
	if got := says(); got != "memory_unavailable 2" {
		t.Errorf("with no answer to the write: %q", got)
	}
	store.write = write
	agent.storeMemory(t.Context(), store, nil)
	if got := says(); got != "" {
		t.Errorf("once they are stored: %q", got)
	}
	if ids := testMemoryIds(readTestMemory(t, store, 0)); !slices.Equal(ids, []Id{second.Id, first.Id, old.Id}) {
		t.Errorf("the memory: %v", ids)
	}

	disabled := true
	if _, err := store.edit(t.Context(), &HarnessMemoryEdit{Vault: world.vaultId, Version: readTestMemory(t, store, 0).Version, Disable: &disabled}, settings); err != nil {
		t.Fatal(err)
	}
	agent.storeMemory(t.Context(), store, []HarnessMemoryEntry{newTestMemoryNote("short lines")})
	if got := says(); got != "" {
		t.Errorf("with the memory turned off: %q", got)
	}
}

// A run keeps what it couldn't store and stores it with its next prompt's notes, once.
func TestHarnessRunStoresItsWaitingNotesLater(t *testing.T) {
	world, store, old := newTestMemoryUnderVersions(t, 600)
	settings := DefaultHarnessSettings()
	settings.MemoryReadTime = 0
	agent := &harnessAgent{harness: &Harness{settings: settings, clock: newHarnessTestClock()}, lifeCtx: t.Context(),
		memory: harnessMemoryPrompt{vault: world.vaultId}}
	first, second := newTestMemoryNote("use the sample file"), newTestMemoryNote("metric units")
	agent.storeMemory(t.Context(), store, []HarnessMemoryEntry{first})
	agent.memory = harnessMemoryPrompt{vault: world.vaultId}
	agent.storeMemory(t.Context(), store, []HarnessMemoryEntry{second})
	if world.vault.writeCount != 0 || len(agent.memory.saved) != 0 || len(agent.memoryWaiting.notes) != 2 {
		t.Fatalf("%d writes, %d stored, %d waiting", world.vault.writeCount, len(agent.memory.saved), len(agent.memoryWaiting.notes))
	}
	// a prompt with nothing of its own to remember
	agent.memory = harnessMemoryPrompt{vault: world.vaultId}
	agent.storeMemory(t.Context(), store, nil)
	if ids := testMemoryIds(readTestMemory(t, store, 0)); !slices.Equal(ids, []Id{second.Id, first.Id, old.Id}) {
		t.Errorf("the memory after the third prompt: %v", ids)
	}
	if len(agent.memory.saved) != 2 || len(agent.memoryWaiting.notes) != 0 {
		t.Errorf("%d stored, %d waiting", len(agent.memory.saved), len(agent.memoryWaiting.notes))
	}
	agent.storeMemory(t.Context(), store, nil)
	if world.vault.writeCount != 1 {
		t.Errorf("%d writes", world.vault.writeCount)
	}
}

// A walk goes on with the one kept below newer versions, and not where one of the writers that one passed over counts
// again; what a save leaves behind holds no older walks.
func TestMemberFileWalkGoesOnBelowNewerVersions(t *testing.T) {
	world := newTestRemovedPhoneWorld(t, `{"version":1,"models":{"tee_only":true}}`, `{"version":1}`, 3000)
	bound := world.settings.ConfigReadVersionMaxCount
	// more new versions than one read walks, once, and one between every two reads after that
	if _, err := world.store.Read(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range bound + 10 {
		world.vault.put(world.enclave, []byte(`{"version":1}`))
	}
	readCount := 1
	for {
		readCount += 1
		before := world.vault.roundCount
		read, err := world.store.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		// a version of the phone costs its bytes too
		if rounds := world.vault.roundCount - before; 2*bound+3 < rounds {
			t.Fatalf("read %d took %d rounds", readCount, rounds)
		}
		if read.Source == MemberHarnessConfigSourceFile {
			if read.Version != 1 || len(read.PassedOver) != int(world.vault.newest())-1 || !slices.IsSortedFunc(read.PassedOver, func(a, b uint64) int { return cmp.Compare(b, a) }) {
				t.Fatalf("read version %d past %d of %d", read.Version, len(read.PassedOver), world.vault.newest())
			}
			break
		}
		if want := (3000+bound+10)/bound + 2; want < readCount {
			t.Fatalf("not found in %d reads", readCount)
		}
		world.vault.put(world.enclave, []byte(`{"version":1}`))
	}

	// the phone counts again: the kept walk passed its versions over, so it isn't gone on with
	world.vault.put(world.enclave, []byte(`{"version":1}`))
	world.authority.consented[world.phone] = true
	for range 2 {
		// more versions of the enclave stand on the phone's than one read walks
		if _, err := world.store.Read(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if read, err := world.store.Read(t.Context()); err != nil || read.Version != 3001 {
		t.Fatalf("with the phone back: %+v, %v", read, err)
	}
	for range 5 {
		world.vault.put(world.laptop, []byte(`{"version":1}`))
		if _, err := world.store.Read(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for _, walk := range world.store.walks.walks {
		if walk.under != nil {
			t.Error("an answered walk holds an older one")
		}
	}
}

// A read evs would not answer below keeps what was walked and asks again, and one whose newest version changed starts
// from the new one.
func TestMemberFileWalkGoesOnAfterAnError(t *testing.T) {
	world := newTestRemovedPhoneWorld(t, `{"version":1,"models":{"tee_only":true}}`, `{"version":1}`, 600)
	if read, err := world.store.Read(t.Context()); err != nil || read.Source != MemberHarnessConfigSourceNotReadToEnd {
		t.Fatalf("the first read: %+v, %v", read, err)
	}
	world.vault.historyErr = errors.New("the network is down")
	if _, err := world.store.Read(t.Context()); err == nil {
		t.Fatal("a read with no answer reads as one")
	}
	world.vault.historyErr = nil
	if read, err := world.store.Read(t.Context()); err != nil || len(read.PassedOver) != 2*world.settings.ConfigReadVersionMaxCount {
		t.Fatalf("the read after it: %+v, %v", read, err)
	}
	// another device's version ends the walk
	newest := world.vault.put(world.laptop, []byte(`{"version":1,"approvals":{"mode":"ask"}}`))
	if read, err := world.store.Read(t.Context()); err != nil || read.Version != newest || len(read.PassedOver) != 0 {
		t.Fatalf("over a new version: %+v, %v", read, err)
	}
	// its writer removed, the walk goes on below it and never answers with it again
	world.authority.consented[world.laptop], world.authority.consented[world.readOnly] = false, true
	if read, err := world.store.Read(t.Context()); err != nil || read.Version == newest || read.PassedOver[0] != newest {
		t.Fatalf("after its writer was removed: %+v, %v", read, err)
	}
}

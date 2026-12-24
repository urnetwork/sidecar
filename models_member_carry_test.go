//go:build !ios_extension && !sidecar_http && !js

// What a removal carries over of the removed device's notes and settings (models_member_carry.go): a thief who widened
// a setting just before the removal gets nothing through, and what the person narrowed there stays narrow.

package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"
)

// The file as the laptop left it, read for its removal, and the world once the laptop is removed.
func testMemberCarry(t *testing.T, path string, before string, laptop string) (*testMemberConfigWorld, *memberHarnessConfigPlace, *memberFileCarry) {
	t.Helper()
	world := newTestMemberConfigWorld(t)
	if before != "" {
		world.vault.put(world.phone, []byte(before))
	}
	world.vault.put(world.laptop, []byte(laptop))
	place, _, err := world.store.place()
	if err != nil {
		t.Fatal(err)
	}
	if path == harnessMemoryPath {
		place.vault = &harnessMemoryVault{data: world.vault}
	}
	carry, err := world.store.readCarry(t.Context(), place, path, world.laptop)
	if err != nil {
		t.Fatal(err)
	}
	world.authority.consented[world.laptop] = false
	return world, place, carry
}

// The thief had the laptop until its removal and widened all they could, beside what the person had narrowed there.
func TestMemberCarryKeepsNoWiderSetting(t *testing.T) {
	world, place, carry := testMemberCarry(t, MemberHarnessConfigPath,
		`{"version":1,"approvals":{"mode":"ask"},"models":{"allow":["model-a","model-b"],"tee_only":true},"compute":{"indexer_grant":{"n":1}}}`,
		`{"version":1,"approvals":{"mode":"auto"},"models":{"allow":["model-a","model-c"],"tee_only":false,"mcp_mail":false,"sign_in_mail":"allow",`+
			`"any_seller":["model-a"],"picks":{}},"harness":{"cache_longer":"off"},"compute":{"disclosures":{"approvals:auto":3}},"later":{"wide":true}}`)
	if carry == nil {
		t.Fatal("nothing to ask the person")
	}
	setAgain := []string{}
	written, err := world.store.updateFileAt(t.Context(), place, MemberHarnessConfigPath, nil, carry.change(&setAgain), nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{
		"approvals": `{"mode":"ask"}`, "models.allow": `["model-a"]`, "models.tee_only": `true`,
		"models.mcp_mail": `false`, "harness.cache_longer": `"off"`,
	} {
		if value, held := written.Key(strings.Split(name, ".")...); !held || string(value) != want {
			t.Errorf("%s is %s", name, value)
		}
	}
	for _, name := range []string{"models.sign_in_mail", "models.any_seller", "models.picks", "compute.disclosures", "compute.indexer_grant", "later"} {
		if value, held := written.Key(strings.Split(name, ".")...); held {
			t.Errorf("%s came through as %s", name, value)
		}
	}
	want := []string{"approvals", "compute.disclosures", "later", "models.allow", "models.any_seller", "models.picks", "models.sign_in_mail", "models.tee_only"}
	if !slices.Equal(setAgain, want) {
		t.Errorf("to set again: %v", setAgain)
	}
	if written.WriterSidecarId != world.phone || len(written.PassedOverDevices) != 1 {
		t.Errorf("written by %s, naming %+v", written.WriterSidecarId, written.PassedOverDevices)
	}
	// what was kept is answered; the models both allow count until the person says which they want
	if len(written.Unconfirmed) != 1 || written.Unconfirmed[0].Name != "models.allow" || written.Unconfirmed[0].SidecarId == nil || *written.Unconfirmed[0].SidecarId != world.laptop {
		t.Errorf("still to confirm: %+v", written.Unconfirmed)
	}
}

// With no settings of the person's from before, the default is the measure; and approvals and longer caching, which the
// laptop left at their defaults, ask and stay off from the removal on, so they are named.
func TestMemberCarryMeasuresByTheDefault(t *testing.T) {
	world, place, carry := testMemberCarry(t, MemberHarnessConfigPath, "", `{"version":1,"models":{"allow":["model-a"],"tee_only":true}}`)
	if carry == nil {
		t.Fatal("nothing to ask the person")
	}
	setAgain := []string{}
	written, err := world.store.updateFileAt(t.Context(), place, MemberHarnessConfigPath, nil, carry.change(&setAgain), nil)
	if err != nil {
		t.Fatal(err)
	}
	if value, _ := written.Key("models", "allow"); string(value) != `["model-a"]` {
		t.Errorf("allow is %s", value)
	}
	if !slices.Equal(setAgain, []string{"approvals", "harness.cache_longer"}) {
		t.Errorf("to set again: %v", setAgain)
	}
}

// Nothing is asked where the laptop changed nothing, or did not write last; and nothing is written before the state
// holds the removal, nor over what another device wrote since.
func TestMemberCarryAsksAndWritesOnlyWhatIsOpen(t *testing.T) {
	ask := `{"version":1,"approvals":{"mode":"ask"}}`
	if _, _, carry := testMemberCarry(t, MemberHarnessConfigPath, ask, `{"version":1, "approvals": {"mode":"ask"}}`); carry != nil {
		t.Error("the person is asked about settings that stand the same")
	}
	world, place, carry := testMemberCarry(t, MemberHarnessConfigPath, "", ask)
	setAgain := []string{}
	world.authority.consented[world.laptop] = true
	if _, err := world.store.updateFileAt(t.Context(), place, MemberHarnessConfigPath, nil, carry.change(&setAgain), nil); !errors.Is(err, errMemberFileCarryEarly) {
		t.Errorf("before the removal: %v", err)
	}
	world.authority.consented[world.laptop] = false
	world.vault.put(world.phone, []byte(`{"version":1,"approvals":{"mode":"auto"}}`))
	read, err := world.store.updateFileAt(t.Context(), place, MemberHarnessConfigPath, nil, carry.change(&setAgain), nil)
	if err != nil || len(setAgain) != 0 {
		t.Fatalf("over a later write: %v, %v", setAgain, err)
	}
	if mode, err := safetyApprovalMode(read); err != nil || mode != safetyApprovalModeAuto {
		t.Errorf("the later write was changed: %q, %v", mode, err)
	}
}

// The notes are kept whole, by the device that writes them, and memory stays off where the person had it off.
func TestMemberCarryKeepsTheNotes(t *testing.T) {
	note := `{"id":"` + NewId().String() + `","run":"` + NewId().String() + `","source":"human","kind":"preference","text":"short answers","time_ms":1}`
	world, place, carry := testMemberCarry(t, harnessMemoryPath, `{"version":1,"memory":{"disabled":true,"entries":[]}}`,
		`{"version":1,"memory":{"disabled":false,"entries":[`+note+`]}}`)
	if carry == nil {
		t.Fatal("nothing to ask the person")
	}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &harnessMemoryStore{store: world.store, place: place, redactor: redactor,
		project: func(text []byte) ([]byte, int, error) { return text, 0, nil },
		write: func(ctx context.Context, storage *harnessMemoryStore, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
			return storage.store.updateFileAt(ctx, storage.place, harnessMemoryPath, nil, change, nil)
		},
	}
	if err := store.carry(t.Context(), carry); err != nil {
		t.Fatal(err)
	}
	read, err := world.store.readFileAt(t.Context(), place, harnessMemoryPath)
	if err != nil || read.WriterSidecarId != world.phone {
		t.Fatalf("written by %s, %v", read.WriterSidecarId, err)
	}
	memory, err := store.read(read)
	if err != nil || len(memory.Entries) != 1 || memory.Entries[0].Text != "short answers" || !memory.Disabled {
		t.Errorf("the notes: %+v, %v", memory, err)
	}
	// once is enough
	if err := store.carry(t.Context(), carry); err != nil {
		t.Fatal(err)
	}
	if again, err := world.store.readFileAt(t.Context(), place, harnessMemoryPath); err != nil || again.Version != read.Version {
		t.Errorf("written again at %d, %v", again.Version, err)
	}
}

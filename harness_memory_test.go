//go:build !ios_extension && !sidecar_http && !js

// The fake vault checks path isolation, consent, redaction, stale edits
// and the effect of disabling memory before a run settles.
package sidecar

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
)

// Map the separate memory file into a fresh single-file test backend.
type harnessMemoryVault struct{ data *testMemberConfigVault }

// Only the designated memory file may be read.
func (self *harnessMemoryVault) History(ctx context.Context, args *EvsReadArgs) (*EvsHistory, error) {
	if args.Path != harnessMemoryPath {
		return nil, errHarnessMemoryInvalid
	}
	held := *args
	held.Path = MemberHarnessConfigPath
	return self.data.History(ctx, &held)
}

// Preserve the selected version while translating its path.
func (self *harnessMemoryVault) ReadHead(ctx context.Context, args *EvsReadArgs, w io.Writer) (*EvsFileInfo, error) {
	if args.Path != harnessMemoryPath {
		return nil, errHarnessMemoryInvalid
	}
	held := *args
	held.Path = MemberHarnessConfigPath
	return self.data.ReadHead(ctx, &held, w)
}

// Match the vault's compare-and-swap behavior.
func (self *harnessMemoryVault) WritePaths(ctx context.Context, args *EvsWritePathsArgs) (*EvsWritePathsResult, error) {
	if len(args.Writes) != 1 || args.Writes[0].Path != harnessMemoryPath {
		return nil, errHarnessMemoryInvalid
	}
	write := *args.Writes[0]
	write.Path = MemberHarnessConfigPath
	return self.data.WritePaths(ctx, &EvsWritePathsArgs{Writes: []*EvsPathWrite{&write}})
}

// A stale edit never deletes an entry added by another writer, and a
// pending note cannot resurrect storage that the person has disabled.
func TestHarnessMemoryVaultVersions(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	place, _, err := world.store.place()
	if err != nil || place == nil {
		t.Fatal(err)
	}
	place.vault = &harnessMemoryVault{data: world.vault}
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &harnessMemoryStore{store: world.store, place: place, redactor: redactor,
		project: func(text []byte) ([]byte, int, error) {
			clean, matches := redactor.Redact(text)
			return clean, len(matches), nil
		},
		write: func(ctx context.Context, storage *harnessMemoryStore, change MemberHarnessConfigChange) (*MemberHarnessConfigRead, error) {
			return storage.store.updateFileAt(ctx, storage.place, harnessMemoryPath, nil, change, nil)
		},
	}
	text, start, end := expandRedactTestText(t, "use «ghp_{alnum:36}»", 3)
	note := HarnessMemoryEntry{Id: NewId(), Run: NewId(), Source: "human", Kind: harnessMemoryPreference, Text: text, Why: "as requested", How: "repeat"}
	settings := DefaultHarnessSettings()
	if err := store.append(t.Context(), place.vaultId, []HarnessMemoryEntry{note}, settings); err != nil {
		t.Fatal(err)
	}
	read := func() *HarnessMemory {
		raw, err := world.store.readFileAt(t.Context(), place, harnessMemoryPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw.Bytes()), text[start:end]) {
			t.Fatal("secret reached the vault")
		}
		memory, err := store.read(raw)
		if err != nil {
			t.Fatal(err)
		}
		return memory
	}
	first := read()
	if len(first.Entries) != 1 || first.Entries[0].Run != note.Run {
		t.Fatalf("read %+v", first)
	}
	edited := "Use the sample file."
	updated, err := store.edit(t.Context(), &HarnessMemoryEdit{Vault: place.vaultId, Version: first.Version, Entry: note.Id, Text: &edited}, settings)
	if err != nil || updated.Entries[0].Text != edited {
		t.Fatalf("edited %+v: %v", updated, err)
	}
	if _, err := store.edit(t.Context(), &HarnessMemoryEdit{Vault: place.vaultId, Version: first.Version, RemoveAll: true}, settings); !errors.Is(err, errHarnessMemoryInvalid) {
		t.Fatalf("stale edit: %v", err)
	}
	disabled := true
	off, err := store.edit(t.Context(), &HarnessMemoryEdit{Vault: place.vaultId, Version: updated.Version, Disable: &disabled}, settings)
	if err != nil || !off.Disabled {
		t.Fatalf("disabled %+v: %v", off, err)
	}
	if err := store.append(t.Context(), place.vaultId, []HarnessMemoryEntry{note}, settings); !errors.Is(err, ErrHarnessConfigRefused) {
		t.Fatalf("stored after disable: %v", err)
	}
	erased, err := store.edit(t.Context(), &HarnessMemoryEdit{Vault: place.vaultId, Version: off.Version, Entry: note.Id}, settings)
	if err != nil || len(erased.Entries) != 0 {
		t.Fatalf("undo %+v: %v", erased, err)
	}
}

// The three closest checked tasks win. Preferences are separate, and
// weak models without a measured override receive preferences alone.
func TestHarnessMemoryRecall(t *testing.T) {
	memory := &HarnessMemory{}
	for i, task := range []string{"paint", "write Go tests", "tests", "write", "write Go"} {
		memory.Entries = append(memory.Entries, HarnessMemoryEntry{Id: NewId(), Text: task, Why: "evidence " + task, TimeMillis: int64(i), Kind: harnessMemorySuccess})
	}
	memory.Entries = append(memory.Entries, HarnessMemoryEntry{Id: NewId(), Kind: harnessMemoryPreference, Text: "short answers"})
	settings := DefaultHarnessSettings()
	text := harnessMemoryContext(memory, "Write Go tests", settings, 4096, true)
	if strings.Count(text, "evidence") != 3 || strings.Contains(text, "paint") || !strings.Contains(text, "evidence write Go tests") || !strings.Contains(text, "short answers") {
		t.Fatalf("recall %q", text)
	}
	weak := harnessMemoryContext(memory, "Write Go tests", settings, 4096, false)
	if strings.Contains(weak, "evidence") || !strings.Contains(weak, "short answers") {
		t.Fatalf("weak recall %q", weak)
	}
	memory.Disabled = true
	if harnessMemoryContext(memory, "write", settings, 4096, true) != "" {
		t.Fatal("disabled memory was recalled")
	}
}

// A length cap through the middle of a credential cannot preserve a fragment
// by preventing recognition. Check the task, the failure and the repair.
func TestHarnessMemoryRedactsBeforeClipping(t *testing.T) {
	redactor, err := NewRedactor(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	store := &harnessMemoryStore{redactor: redactor}
	text, start, end := expandRedactTestText(t, "stored «ghp_{alnum:36}»", 7)
	limit := end - 4
	note, err := store.checkedEntry(HarnessMemoryEntry{Text: text, Why: text, How: text}, limit)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{note.Text, note.Why, note.How} {
		if len(field) > limit || strings.Contains(field, text[start:limit]) || !strings.HasPrefix(field, "stored ") {
			t.Fatal("memory preserved part of the credential or lost its prefix")
		}
	}
}

// The memory as world's phone reads it.
func (self *testMemberConfigWorld) memory(t *testing.T) (*HarnessMemory, error) {
	read := func(ctx context.Context) (*HarnessMemory, error) {
		place, err := harnessMemoryPlace(self.store)
		if err != nil {
			return nil, err
		}
		place.vault = &harnessMemoryVault{data: self.vault}
		raw, err := self.store.readFileAt(ctx, place, harnessMemoryPath)
		if err != nil {
			return nil, err
		}
		return harnessReadMemory(raw)
	}
	return harnessMemoryView(t.Context(), read, func() (bool, error) { return self.store.neverHeldVault(t.Context()) })
}

// Nothing is remembered only where a state that covers the network's whole log names no vault of the member.
func TestHarnessMemoryOfAMemberWithNoVault(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.authority.vaults = map[Id]Id{}
	world.store.args.Covered = func(context.Context) (MemberHarnessConfigAuthority, error) { return world.authority, nil }
	if memory, err := world.memory(t); err != nil || memory.Vault != (Id{}) || memory.Disabled || len(memory.Entries) != 0 {
		t.Errorf("no vault on any device: %+v, %v", memory, err)
	}
	// a device that belongs to no member has no memory to read, which is no empty one
	world.store = world.storeOf(t, world.tagged)
	if memory, err := world.memory(t); !errors.Is(err, ErrHarnessConfigNoVault) {
		t.Errorf("a device of no member: %+v, %v", memory, err)
	}
}

// A member who has a vault that this device can't read yet is never shown an empty memory: not while the device's state
// is older than the vault, not while it can't learn the newest one, and not before the vault's keys have come.
func TestHarnessMemoryOfAVaultThisDeviceHasNotYet(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	kept := []byte(`{"version":1,"memory":{"entries":[{"id":"` + NewId().String() + `","run":"` + NewId().String() + `","source":"human","kind":"preference","text":"short"}]}}`)
	world.vault.put(world.laptop, kept)
	newest := *world.authority
	newest.vaults = map[Id]Id{world.member: world.vaultId}

	world.authority.vaults = map[Id]Id{}
	if memory, err := world.memory(t); err == nil {
		t.Errorf("with nothing that covers the log: %+v", memory)
	}
	offline := errors.New("no route")
	world.store.args.Covered = func(context.Context) (MemberHarnessConfigAuthority, error) {
		return nil, fmt.Errorf("%w: %w", ErrHarnessConfigUnavailable, offline)
	}
	if memory, err := world.memory(t); !errors.Is(err, offline) {
		t.Errorf("offline: %+v, %v", memory, err)
	}
	// the covering state names the vault, which the device's own state then does too
	world.store.args.Covered = func(context.Context) (MemberHarnessConfigAuthority, error) {
		*world.authority = newest
		return world.authority, nil
	}
	if memory, err := world.memory(t); err != nil || memory.Vault != world.vaultId || len(memory.Entries) != 1 {
		t.Errorf("a state older than the vault: %+v, %v", memory, err)
	}
	for _, keyErr := range []error{ErrGkmKeyMissing, ErrGkmWait, ErrGkmResyncNeeded, ErrEvsRepoKeying} {
		world.vault.historyErr = fmt.Errorf("the vault's head: %w", keyErr)
		if memory, err := world.memory(t); !errors.Is(err, ErrHarnessMemoryWaiting) || !errors.Is(err, keyErr) {
			t.Errorf("before its keys: %+v, %v", memory, err)
		}
	}
}

// A vault that fails to open is an error of its own: neither an empty memory nor a wait for another device.
func TestHarnessMemoryOfAVaultThatDoesNotOpen(t *testing.T) {
	world := newTestMemberConfigWorld(t)
	world.store.args.Covered = func(context.Context) (MemberHarnessConfigAuthority, error) { return world.authority, nil }
	broken := errors.New("a statement that does not verify")
	world.vault.historyErr = broken
	if memory, err := world.memory(t); !errors.Is(err, broken) || errors.Is(err, ErrHarnessMemoryWaiting) {
		t.Errorf("a vault that fails: %+v, %v", memory, err)
	}
	world.vault.historyErr = nil
	world.vault.put(world.laptop, []byte("not the memory"))
	if memory, err := world.memory(t); !errors.Is(err, ErrHarnessConfigUnreadable) {
		t.Errorf("a file that does not read: %+v, %v", memory, err)
	}
	// more versions than the store reads, none by a device it takes from: what is older isn't known yet, and isn't empty
	for range world.settings.ConfigReadVersionMaxCount + 1 {
		world.vault.put(world.tagged, []byte("{}"))
	}
	if memory, err := world.memory(t); err != nil || !memory.isNotRead || memory.OlderBelow == 0 || len(memory.Entries) != 0 {
		t.Errorf("past the versions it reads: %+v, %v", memory, err)
	}
	world.authority.consented[world.phone] = false
	if memory, err := world.memory(t); !errors.Is(err, ErrHarnessConfigRefused) {
		t.Errorf("without consent: %+v, %v", memory, err)
	}
}

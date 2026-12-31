//go:build !ios_extension && !sidecar_http && !js

// The fake vault checks path isolation, consent, redaction, stale edits
// and the effect of disabling memory before a run settles.
package sidecar

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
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
	for _, keyErr := range []error{ErrGkmKeyMissing, ErrGkmWait, ErrEvsRepoKeying} {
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

// A prompt's checked work leaves one entry, whatever other replies the run's end check brings. The paired mentor's words
// below its PASS are how the work was done, and the record's own facts are where no mentor gave any.
func TestHarnessMemoryCheckedWork(t *testing.T) {
	run, passed := NewId(), harnessOutcome{status: "passed", detail: "confirmed report.md"}
	guard := &harnessAmplifier{checks: passed, files: map[string]bool{"report.md": true}}
	memory := &harnessMemoryPrompt{task: harnessPersonMessage{id: "0a1b2c3d", text: "Write the weekly report"}}
	template, ok := memory.checkedWork(run, guard, 1024)
	if !ok || template.Kind != harnessMemorySuccess || template.Run != run || template.Source != memory.task.id || template.Text != memory.task.text ||
		template.Why != passed.detail || template.How != "Verified 1 workspace files.\nreport.md" {
		t.Fatalf("the template entry is %+v", template)
	}
	const approach = "Read numbers.csv first.\nThen fill report.md from it."
	memory.approach = harnessMentorApproach("[Mentor large]\nPASS\n" + approach + "\n[/Mentor]")
	if written, ok := memory.checkedWork(run, guard, 1024); !ok || written.How != approach || written.Why != passed.detail {
		t.Fatalf("the mentor's entry is %+v", written)
	}
	for _, advice := range []string{"[Mentor large]\nPASS\n[/Mentor]", "[Mentor large]\nThe total is wrong.\n[/Mentor]"} {
		if said := harnessMentorApproach(advice); said != "" {
			t.Fatalf("%q says the work was done by %q", advice, said)
		}
	}
	const grade = `[{"category":"delivery"}]`
	if said, how := harnessGradeApproach(grade + "\nHOW\n" + approach + "\n"); said != grade || how != approach {
		t.Fatalf("a mentor's grade reads %q, done by %q", said, how)
	}
	if said, how := harnessGradeApproach(grade); said != grade || how != "" {
		t.Fatalf("a bare grade reads %q, done by %q", said, how)
	}
	memory.kept = true
	if again, ok := memory.checkedWork(run, guard, 1024); ok {
		t.Fatalf("a second reply to one prompt left %+v", again)
	}
	guard.checks.status = "none"
	if unchecked, ok := (&harnessMemoryPrompt{task: memory.task}).checkedWork(run, guard, 1024); ok {
		t.Fatalf("unchecked work left %+v", unchecked)
	}
}

// PAR-11. A reply that is there waits for no store: what its run learned is kept behind the run once the store has had
// MemoryKeepTimeout, as the run itself writes it.
func TestHarnessMemoryOfAnAnsweredRunWaitsForNoStore(t *testing.T) {
	member, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
	server.know(harnessMemoryPath)
	settings := DefaultHarnessSettings()
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Settings: settings})
	world.harness.network = &harnessSidecarNetwork{sidecar: member.core}
	agent := world.agent(t, nil).(*harnessAgent)
	agent.memory.vault = member.vault.repoId
	agent.memory.notes = []HarnessMemoryEntry{{Id: NewId(), Run: agent.run.Id(), Source: "human", Kind: harnessMemoryPreference,
		Text: "Write short sentences.", Why: "as requested", How: "in every reply"}}
	agent.amplifier.checks.status = "passed"
	storage, err := member.core.memoryStore()
	if err != nil {
		t.Fatal(err)
	}
	answered := make(chan struct{})
	release := sync.OnceFunc(func() { close(answered) })
	defer release()
	server.onPush = func(*EvsStatement) {
		world.clock.Advance(settings.MemoryKeepTimeout)
		<-answered
	}
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		agent.finishMemory(t.Context())
	}()
	select {
	case <-finished:
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("the run waits for the store past MemoryKeepTimeout")
	}
	if len(agent.memory.saved) != 0 {
		t.Fatal("the run took a write the store has not answered for a kept one")
	}
	release()
	agent.summaries.Wait()
	raw, err := storage.store.readFileAt(t.Context(), storage.place, harnessMemoryPath)
	if err != nil {
		t.Fatal(err)
	}
	memory, err := storage.read(raw)
	if err != nil || len(memory.Entries) != 1 || memory.Entries[0].Run != agent.run.Id() {
		t.Fatalf("the store that answered later holds %+v, %v", memory, err)
	}
}

// The memory as core's member has it in their vault, read past what the device keeps of it.
func testHarnessMemoryStored(t *testing.T, core *Sidecar) *HarnessMemory {
	t.Helper()
	storage, err := core.memoryStore()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := storage.store.readFileAt(t.Context(), storage.place, harnessMemoryPath)
	if err != nil {
		t.Fatal(err)
	}
	memory, err := storage.read(raw)
	if err != nil {
		t.Fatal(err)
	}
	return memory
}

// Ends the prompt task of agent with its check passed, as far as the memory goes.
func finishTestHarnessMemory(t *testing.T, agent *harnessAgent, task string) {
	t.Helper()
	agent.memory.task = harnessPersonMessage{id: "0a1b2c3d", text: task}
	agent.amplifier.checks = harnessOutcome{status: "passed", detail: "confirmed report.md"}
	agent.finishMemory(t.Context())
	agent.summaries.Wait()
}

// BOT-12. Every statement any of the network's devices posts moves its config on, and a run's own repos and their keys
// post theirs as its first prompt opens and while a short run ends. The config moves once under one act on the memory,
// which starts over: a run's work is remembered, a prompt opens with what is, and the person's edit is made.
func TestHarnessMemoryWhileTheNetworksConfigMovesOn(t *testing.T) {
	const earlier, task = "Write the weekly report for week 48", "Write the weekly report for week 49"
	entry := HarnessMemoryEntry{Id: NewId(), Run: NewId(), Source: "0a1b2c3d", Kind: harnessMemorySuccess, Text: earlier, Why: "confirmed report.md", How: "Verified 1 workspace files."}
	seeded, err := json.Marshal(map[string]any{"version": 1, "memory": &HarnessMemory{Entries: []HarnessMemoryEntry{entry}}})
	if err != nil {
		t.Fatal(err)
	}
	for name, act := range map[string]func(t *testing.T, core *Sidecar, agent *harnessAgent, stands *HarnessMemory){
		"the read a prompt opens with": func(t *testing.T, core *Sidecar, agent *harnessAgent, stands *HarnessMemory) {
			messages := []*HarnessPiMessage{}
			if err := agent.recallMemory(t.Context(), &HarnessOrigin{Kind: HarnessOriginPerson}, task, &messages); err != nil {
				t.Fatal(err)
			}
			if len(messages) != 1 || !strings.Contains(messages[0].Text(), earlier) || agent.memory.vault == (Id{}) {
				t.Errorf("the prompt opened with %d messages of memory, for the vault %s", len(messages), agent.memory.vault)
			}
		},
		"a run's write": func(t *testing.T, core *Sidecar, agent *harnessAgent, stands *HarnessMemory) {
			agent.memory.vault = stands.Vault
			finishTestHarnessMemory(t, agent, task)
			if notStored := agent.notesNotStored(); notStored != nil {
				t.Errorf("the run says %+v isn't stored", notStored)
			}
			if memory := testHarnessMemoryStored(t, core); len(memory.Entries) != 2 || memory.Entries[0].Run != agent.run.Id() || memory.Entries[0].Text != task {
				t.Errorf("the run left %+v", memory.Entries)
			}
		},
		"the person's edit": func(t *testing.T, core *Sidecar, agent *harnessAgent, stands *HarnessMemory) {
			edited, err := core.EditHarnessMemory(t.Context(), testMemberConfigConfirmed, &HarnessMemoryEdit{Vault: stands.Vault, Version: stands.Version, Entry: entry.Id})
			if err != nil || len(edited.Entries) != 0 {
				t.Errorf("erasing the one entry left %+v: %v", edited, err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			member, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
			server.know(harnessMemoryPath)
			member.vault.push(&evsTestChange{path: harnessMemoryPath, content: seeded})
			world := newHarnessTestWorld(t, nil, nil, nil)
			agent := world.agent(t, nil).(*harnessAgent)
			world.harness.network = &harnessSidecarNetwork{sidecar: member.core}
			stands := testHarnessMemoryStored(t, member.core)
			// under the act's own first read
			var moved atomic.Bool
			member.vault.beforeRead = func(*protocol.EvsReadRequest) {
				if moved.CompareAndSwap(false, true) {
					member.config.admitMemberDevice("a new device")
				}
			}
			act(t, member.core, agent, stands)
			if !moved.Load() {
				t.Error("the config never moved on")
			}
		})
	}
}

// A prompt goes on without the memory that a slow store has not given (D-PAR-10), and what its run learns is remembered
// all the same. Whether the person turned their memory off is asked by the write then, and nothing is kept where they did.
func TestHarnessMemoryOfARunItsStoreAnsweredTooLate(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		member, server := newTestSafetyApprovalWriter(t, `{"version":1}`)
		server.know(harnessMemoryPath)
		member.vault.push(&evsTestChange{path: harnessMemoryPath, content: fmt.Appendf(nil, `{"version":1,"memory":{"disabled":%t,"entries":[]}}`, disabled)})
		store, err := member.core.MemberHarnessConfig()
		if err != nil {
			t.Fatal(err)
		}
		func() {
			store.stateLock.Lock()
			defer store.stateLock.Unlock()
			store.slow = true
		}()
		opened := make(chan struct{})
		member.vault.beforeRead = func(*protocol.EvsReadRequest) { <-opened }
		world := newHarnessTestWorld(t, nil, nil, nil)
		agent := world.agent(t, nil).(*harnessAgent)
		world.harness.network = &harnessSidecarNetwork{sidecar: member.core}
		const task = "Write the weekly report for week 48"
		messages := []*HarnessPiMessage{}
		err = agent.recallMemory(t.Context(), &HarnessOrigin{Kind: HarnessOriginPerson}, task, &messages)
		close(opened)
		if err != nil || len(messages) != 0 {
			t.Fatalf("the prompt opened with %d messages of memory: %v", len(messages), err)
		}
		finishTestHarnessMemory(t, agent, task)
		if notStored := agent.notesNotStored(); notStored != nil {
			t.Errorf("memory off %t: the run says %+v isn't stored", disabled, notStored)
		}
		memory, want := testHarnessMemoryStored(t, member.core), 1
		if disabled {
			want = 0
		}
		if len(memory.Entries) != want || memory.Disabled != disabled {
			t.Errorf("memory off %t: the run left %+v", disabled, memory)
		}
	}
}

// A run that has its answer waits MemoryKeepTimeout for a slow store to keep what it learned, and the write goes on
// behind it (D-PAR-10); a stop ends a write the run waits for, and closing the agent ends one it left.
func TestHarnessMemoryWriteOutlastsItsRun(t *testing.T) {
	settings := DefaultHarnessSettings()
	world := newHarnessTestWorld(t, nil, nil, &HarnessArgs{Settings: settings})
	agent := world.agent(t, nil).(*harnessAgent)
	refused := errors.New("the vault refused")
	for _, want := range []error{nil, refused} {
		if err := agent.keepMemory(t.Context(), func(context.Context) error { return want }); err != want {
			t.Fatalf("a write in time answers %v, want %v", err, want)
		}
	}
	ended := make(chan error, 1)
	stopped, stop := context.WithCancel(t.Context())
	if err := agent.keepMemory(stopped, func(ctx context.Context) error {
		stop()
		<-ctx.Done()
		ended <- ctx.Err()
		return nil
	}); !errors.Is(err, context.Canceled) {
		t.Fatalf("a stopped run's write answers %v", err)
	}
	<-ended

	answers := make(chan struct{})
	slow := func(ctx context.Context) error {
		world.clock.Advance(settings.MemoryKeepTimeout)
		select {
		case <-answers:
		case <-ctx.Done():
		}
		ended <- ctx.Err()
		return ctx.Err()
	}
	if err := agent.keepMemory(t.Context(), slow); !errors.Is(err, errHarnessMemoryLate) {
		t.Fatalf("a slow store's write answers %v", err)
	}
	close(answers)
	if err := <-ended; err != nil {
		t.Fatalf("the write left behind the run ended with %v", err)
	}
	answers = nil
	if err := agent.keepMemory(t.Context(), slow); !errors.Is(err, errHarnessMemoryLate) {
		t.Fatalf("a slow store's write answers %v", err)
	}
	agent.Close()
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("the closed agent's write ended with %v", err)
	}
}

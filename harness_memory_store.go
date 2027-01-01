//go:build !ios_extension && !sidecar_http

// Memory (§31.12 and §33.7) lives in a separate versioned member-vault file.
// The same member writer checks, alarm, authenticated read and conditional
// head update as harness/config.json apply. Tools cannot write harness/.
// A model has no API to edit a previous entry or enable storage.
package sidecar

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// Private member-vault path and the three supported kinds.
const (
	harnessMemoryPath       = "harness/memory.json"
	harnessMemorySuccess    = "success"
	harnessMemoryRepair     = "repair"
	harnessMemoryPreference = "preference"
)

// One stored note. A preference's source names a person's message in Run.
type HarnessMemoryEntry struct {
	Ambiguous     bool                  `json:"ambiguous,omitempty"`
	PassedCheck   string                `json:"passed_check,omitempty"`
	RepairSources []HarnessRepairSource `json:"repair_sources,omitempty"`
	Id            Id                    `json:"id"`
	Run           Id                    `json:"run"`
	Source        string                `json:"source"`
	Kind          string                `json:"kind"`
	Text          string                `json:"text"`
	Why           string                `json:"why,omitempty"`
	How           string                `json:"how,omitempty"`
	TimeMillis    int64                 `json:"time_ms"`
}

// A newest-first view, pinned to one vault for edits.
type HarnessMemory struct {
	Vault    Id                   `json:"vault"`
	Version  uint64               `json:"version"`
	Disabled bool                 `json:"disabled"`
	Entries  []HarnessMemoryEntry `json:"entries"`
	// The version below which nobody read the memory's history, 0 where it was read to its end: older notes may stand
	// there, which the person reads with HarnessMemoryBelow. The file's own say, never the stored memory's.
	OlderBelow uint64 `json:"older_below,omitempty"`
	// The devices whose notes aren't used since they count no longer, for a line of the page each: they are still in the
	// history. The file's own say too.
	PassedOver []*MemberHarnessConfigPassedOver `json:"passed_over,omitempty"`
	// no version that counts was found yet, so what is here says nothing about the notes
	isNotRead bool
}

// The person may edit preference text, undo a note, clear all or switch
// memory off. A stale version refuses the edit instead of erasing a new note.
type HarnessMemoryEdit struct {
	Vault     Id      `json:"vault"`
	Version   uint64  `json:"version"`
	Disable   *bool   `json:"disable,omitempty"`
	RemoveAll bool    `json:"remove_all,omitempty"`
	Entry     Id      `json:"entry,omitempty"`
	Text      *string `json:"text,omitempty"`
}

// The state this device holds names no vault of the member. That says nothing yet: the state may be older than the
// vault (HarnessMemory).
var errHarnessMemoryUnopened = fmt.Errorf("%w in the state this device holds", ErrHarnessConfigNoVault)

// The member has a vault, and this device waits for another of theirs before it can read it.
var ErrHarnessMemoryWaiting = errors.New("the member's vault waits for another of their devices")

// A malformed memory entry never supplies text to an agent.
var errHarnessMemoryInvalid = errors.New("invalid or stale harness memory")

// A note nobody asked for never starts the memory again over versions that weren't read: the notes from before would be
// out of sight. Nothing was written, and the next try goes on reading where this one stopped.
var errHarnessMemoryNotRead = errors.New("the harness memory's older versions are not read yet: try again")

// Vault and redactor are resolved for a single operation.
type harnessMemoryStore struct {
	current  func(context.Context, *harnessMemoryStore) (*MemberHarnessConfigRead, error)
	write    func(context.Context, *harnessMemoryStore, MemberHarnessConfigChange) (*MemberHarnessConfigRead, error)
	store    *MemberHarnessConfig
	place    *memberHarnessConfigPlace
	redactor *Redactor
	project  func([]byte) ([]byte, int, error)
	// the person's own save, nil for a run's
	saving *harnessSaving
}

// Require the reading device to be an ordinary consented member device.
func (self *Sidecar) memoryStore() (*harnessMemoryStore, error) {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	place, err := harnessMemoryPlace(store)
	if err != nil {
		return nil, err
	}
	spool, err := self.Spool()
	if err != nil {
		return nil, err
	}
	return &harnessMemoryStore{current: self.readHarnessMemory, write: self.writeHarnessMemory, store: store, place: place, redactor: spool.Redactor()}, nil
}

// The place of the member's config, or why memory can't be written there.
func harnessMemoryPlace(store *MemberHarnessConfig) (*memberHarnessConfigPlace, error) {
	place, missing, err := store.place()
	if err != nil {
		return nil, err
	}
	if missing != nil && missing.Source == MemberHarnessConfigSourceMissing {
		return nil, errHarnessMemoryUnopened
	}
	if missing != nil || place == nil {
		return nil, store.noVault()
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, ErrHarnessConfigRefused
	}
	return place, nil
}

// Runs act, one read or write of the memory's file, at storage's place, and again at the place the network's config gives
// now where that moved on under it: a run's own repos and their keys move it in the very seconds in which its prompt
// reads the memory and a short run writes it. A write that landed unheard does no harm the second time: a run's finds its
// notes by their ids (append), and a person's names the version it was made on (edit).
func (self *Sidecar) atHarnessMemory(ctx context.Context, storage *harnessMemoryStore, act func() (*MemberHarnessConfigRead, error)) (*MemberHarnessConfigRead, error) {
	for attempt := 1; ; attempt += 1 {
		read, err := act()
		// an attempt's own context ends with what it was bound to
		moved := errors.Is(err, ErrHarnessConfigUnavailable) || errors.Is(err, context.Canceled)
		if !moved || !storage.store.startsOver(ctx, storage.place, attempt) {
			return read, err
		}
		place, placeErr := harnessMemoryPlace(storage.store)
		if placeErr != nil {
			return nil, placeErr
		}
		if place.vaultId != storage.place.vaultId {
			return nil, err
		}
		if storage.saving != nil {
			// what moved the config on may have taken the right to a person's save
			if err := checkHarnessConfigWriter(place.authority, place.sidecarId); err != nil {
				return nil, err
			}
		}
		storage.place = place
	}
}

// Read a snapshot. The file's vault and version come only from verified storage.
func harnessReadMemory(read *MemberHarnessConfigRead) (*HarnessMemory, error) {
	memory := &HarnessMemory{Entries: []HarnessMemoryEntry{}}
	if read.Source == MemberHarnessConfigSourceUnreadable {
		return nil, ErrHarnessConfigUnreadable
	}
	if raw, ok := read.Key("memory"); ok {
		if err := json.Unmarshal(raw, memory); err != nil {
			return nil, errHarnessMemoryInvalid
		}
	}
	memory.Vault, memory.Version, memory.OlderBelow, memory.PassedOver = read.VaultId, read.Version, read.OlderBelow, read.PassedOverDevices
	memory.isNotRead = read.Source == MemberHarnessConfigSourceNotReadToEnd
	memory.Disabled = memory.Disabled || read.isMemoryOff
	for _, entry := range memory.Entries {
		if entry.Id == (Id{}) || entry.Run == (Id{}) || entry.Source == "" || strings.TrimSpace(entry.Text) == "" {
			return nil, errHarnessMemoryInvalid
		}
		switch entry.Kind {
		case harnessMemorySuccess, harnessMemoryRepair, harnessMemoryPreference:
		default:
			return nil, errHarnessMemoryInvalid
		}
	}
	return memory, nil
}

// The member's current private view. A member whose vault no device made yet has nothing remembered, and the answer
// names no vault. Whatever else keeps this device from reading the memory is an error, never an empty memory:
// ErrHarnessMemoryWaiting where another of the member's devices has to act first.
func (self *Sidecar) HarnessMemory(ctx context.Context) (*HarnessMemory, error) {
	return harnessMemoryView(ctx, self.recallHarnessMemory, func() (bool, error) {
		store, err := self.MemberHarnessConfig()
		if err != nil {
			return false, err
		}
		return store.neverHeldVault(ctx)
	})
}

// Reads memory, answering empty memory when the member never held a vault.
func harnessMemoryView(ctx context.Context, read func(context.Context) (*HarnessMemory, error), neverHeldVault func() (bool, error)) (*HarnessMemory, error) {
	memory, err := read(ctx)
	if errors.Is(err, errHarnessMemoryUnopened) {
		never, neverErr := neverHeldVault()
		if neverErr != nil {
			return nil, neverErr
		}
		if never {
			return &HarnessMemory{Entries: []HarnessMemoryEntry{}}, nil
		}
		memory, err = read(ctx)
	}
	if err != nil && (gkmRotationWaits(err) || errors.Is(err, ErrEvsRepoKeying)) {
		return nil, fmt.Errorf("%w: %w", ErrHarnessMemoryWaiting, err)
	}
	return memory, err
}

// The memory as a run recalls it, from the state this device holds, with no wait for a newer one.
func (self *Sidecar) recallHarnessMemory(ctx context.Context) (*HarnessMemory, error) {
	return self.keptHarnessMemory(ctx, false)
}

// The memory a prompt opens with. Where this device holds none and the store has not answered in time, the prompt goes
// on without it, since a turn never waits for the store (D-PAR-10), and a later one has it.
func (self *Sidecar) promptHarnessMemory(ctx context.Context) (*HarnessMemory, error) {
	return self.keptHarnessMemory(ctx, true)
}

// The member's memory for a run to go on with. optional leaves a slow store's silence as errHarnessConfigLate, as a
// prompt does.
func (self *Sidecar) keptHarnessMemory(ctx context.Context, optional bool) (*HarnessMemory, error) {
	storage, err := self.memoryStore()
	if err != nil {
		return nil, err
	}
	read, err := self.atHarnessMemory(ctx, storage, func() (*MemberHarnessConfigRead, error) {
		return self.readHarnessMemberFile(ctx, storage.store, storage.place, harnessMemoryPath, optional)
	})
	if err != nil {
		return nil, err
	}
	return storage.read(read)
}

// The memory's file as the vault holds it now, for a run's own write (readOn).
func (self *Sidecar) readHarnessMemory(ctx context.Context, storage *harnessMemoryStore) (*MemberHarnessConfigRead, error) {
	return self.atHarnessMemory(ctx, storage, func() (*MemberHarnessConfigRead, error) {
		return self.readHarnessMemberFileBelow(ctx, storage.store, storage.place, harnessMemoryPath, 0)
	})
}

// The newest notes that count below a version HarnessMemory named (OlderBelow), for the person to read: nothing else
// takes anything from them. OlderBelow of the answer names how far a read got that found none yet; asked with the same
// version again, the next one goes on from there.
func (self *Sidecar) HarnessMemoryBelow(ctx context.Context, below uint64) (*HarnessMemory, error) {
	storage, err := self.memoryStore()
	if err != nil {
		return nil, err
	}
	if below == 0 {
		return nil, errHarnessMemoryInvalid
	}
	read, err := self.atHarnessMemory(ctx, storage, func() (*MemberHarnessConfigRead, error) {
		return self.readHarnessMemberFileBelow(ctx, storage.store, storage.place, harnessMemoryPath, below)
	})
	if err != nil {
		return nil, err
	}
	return storage.read(read)
}

// The personal redactor applies today's rules to old bytes without adding
// sightings, forwarding destinations or questions to the current session.
type harnessMemoryProjector interface {
	projectDetached([]byte) ([]byte, int, error)
}

// The capture redactor is also the fail-closed reader on hosts without a
// personal list implementation. A failed personal projection never falls back.
func (self *harnessMemoryStore) projectField(text []byte) ([]byte, int, error) {
	if self.project != nil {
		return self.project(text)
	}
	if self.redactor == nil {
		return nil, 0, ErrHarnessConfigUnavailable
	}
	if history, ok := any(self.redactor).(harnessMemoryProjector); ok {
		return history.projectDetached(text)
	}
	clean, matches := self.redactor.Redact(text)
	return clean, len(matches), nil
}

// Only a canonical Pi entry id is operational provenance. Earlier or
// imported source descriptions must pass through the same filter as a note.
func (self *HarnessMemoryEntry) memoryFields() []*string {
	fields := []*string{&self.Text, &self.Why, &self.How, &self.PassedCheck}
	addSource := func(source *string) {
		if len(*source) == 8 && *source == strings.ToLower(*source) {
			if _, err := hex.DecodeString(*source); err == nil {
				return
			}
		}
		fields = append(fields, source)
	}
	addSource(&self.Source)
	for i := range self.RepairSources {
		addSource(&self.RepairSources[i].Source)
	}
	return fields
}

// Decode to a private copy before applying the current rules. A projection
// failure withholds the entire snapshot, including from a competing edit.
func (self *harnessMemoryStore) read(read *MemberHarnessConfigRead) (*HarnessMemory, error) {
	memory, err := harnessReadMemory(read)
	if err != nil {
		return nil, err
	}
	for i := range memory.Entries {
		for _, field := range memory.Entries[i].memoryFields() {
			if *field == "" {
				continue
			}
			text, _, err := self.projectField([]byte(*field))
			if err != nil {
				return nil, err
			}
			*field = string(text)
		}
	}
	return memory, nil
}

// Redact each text separately before any bytes can enter durable storage. The memory keeps no credential: a value the
// person has not answered for is its marker here at once, while the record holds it as written (DESIGN-COMPUTE §31.12,
// §37.7).
func (self *harnessMemoryStore) redact(entry *HarnessMemoryEntry) error {
	if self.redactor == nil {
		return ErrHarnessConfigUnavailable
	}
	for _, field := range entry.memoryFields() {
		if *field == "" {
			continue
		}
		clean, _ := self.redactor.RedactAt(&RedactWhere{Masked: true}, []byte(*field))
		*field = string(clean)
	}
	return nil
}

// text, redacted already, cut to at most limit bytes: before a value the person kept that would stand there in part, since
// they may redact it later and nothing finds half a value (DESIGN-COMPUTE §37.8's cut row).
func (self *harnessMemoryStore) cut(text string, limit int) string {
	end := min(len(text), limit)
	if self.redactor != nil {
		end = self.redactor.WholeEnd([]byte(text), end)
	}
	return strings.ToValidUTF8(text[:end], "")
}

// One typed transaction. The closure runs again on a competing device's write.
func (self *harnessMemoryStore) update(ctx context.Context, change func(*HarnessMemory) error) (*HarnessMemory, error) {
	read, err := self.write(ctx, self, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		memory, err := self.read(read)
		if err != nil {
			return nil, err
		}
		if err := change(memory); err != nil {
			return nil, err
		}
		// A rewrite includes retained notes. Recheck their write permissions
		// even when the only requested change was the enabled flag.
		for i := range memory.Entries {
			if err := self.redact(&memory.Entries[i]); err != nil {
				return nil, err
			}
			// what the memory's limit cut away may have been all the words, and no memory opens with a note that has none
			if strings.TrimSpace(memory.Entries[i].Text) == "" {
				memory.Entries[i].Text = "…"
			}
		}
		memory.Vault, memory.Version, memory.OlderBelow, memory.PassedOver = Id{}, 0, 0, nil
		encoded, err := json.Marshal(memory)
		if err != nil {
			return nil, err
		}
		return []*MemberHarnessConfigEdit{{Path: []string{"memory"}, Value: encoded}}, nil
	})
	if err != nil {
		return nil, err
	}
	return self.read(read)
}

// The app's confirmed, version-bound Settings action.
func (self *Sidecar) EditHarnessMemory(ctx context.Context, confirmation *MemberHarnessConfigUpdateArgs, edit *HarnessMemoryEdit) (*HarnessMemory, error) {
	if err := checkHarnessConfigConfirmation(confirmation); err != nil {
		return nil, err
	}
	storage, err := self.memoryStore()
	if err != nil {
		return nil, err
	}
	if err := checkHarnessConfigWriter(storage.place.authority, storage.place.sidecarId); err != nil {
		return nil, err
	}
	if storage.saving, err = storage.savingOf(edit); err != nil {
		return nil, err
	}
	return storage.edit(ctx, edit, DefaultHarnessSettings())
}

// The edit as the person confirms it: another text for a note, or memory switched on again.
func (self *harnessMemoryStore) savingOf(edit *HarnessMemoryEdit) (*harnessSaving, error) {
	content, err := json.Marshal(edit)
	if err != nil {
		return nil, err
	}
	// one save, however often its write starts over (atHarnessMemory), so the person answers for it once
	saving := &harnessSaving{save: HarnessSaveMemoryOn, content: content, answer: &harnessSaveAnswer{}}
	if edit != nil && edit.Text != nil {
		saving.save = HarnessSaveMemoryText
	}
	saving.facts = harnessSaveFact(func(facts *harnessSaveFacts) {
		if saving.save == HarnessSaveMemoryText {
			facts.agent("").whole(HarnessSaveFactMemory, *edit.Text)
		} else {
			facts.part(HarnessSaveWordMemoryOn, "agents remember again").agent("")
		}
	})
	saving.needed = func(read *MemberHarnessConfigRead) bool {
		if edit.Text == nil && (edit.Disable == nil || *edit.Disable) {
			return false
		}
		memory, err := self.read(read)
		if err != nil {
			return true
		}
		if edit.Text == nil {
			return memory.Disabled
		}
		return !slices.ContainsFunc(memory.Entries, func(entry HarnessMemoryEntry) bool {
			return entry.Id == edit.Entry && entry.Text == *edit.Text
		})
	}
	return saving, nil
}

// Every operation must name exactly one change. No text supplied by the
// app can change a checked result into a preference.
func (self *harnessMemoryStore) edit(ctx context.Context, edit *HarnessMemoryEdit, settings *HarnessSettings) (*HarnessMemory, error) {
	if edit == nil {
		return nil, errHarnessMemoryInvalid
	}
	return self.update(ctx, func(memory *HarnessMemory) error {
		if edit.Vault != memory.Vault || edit.Version != memory.Version {
			return errHarnessMemoryInvalid
		}
		switch {
		case edit.Disable != nil && !edit.RemoveAll && edit.Entry == (Id{}) && edit.Text == nil:
			memory.Disabled = *edit.Disable
		case edit.Disable == nil && edit.RemoveAll && edit.Entry == (Id{}) && edit.Text == nil:
			memory.Entries = []HarnessMemoryEntry{}
		case edit.Disable == nil && !edit.RemoveAll && edit.Entry != (Id{}):
			index := slices.IndexFunc(memory.Entries, func(entry HarnessMemoryEntry) bool { return entry.Id == edit.Entry })
			if index < 0 {
				return errHarnessMemoryInvalid
			}
			if edit.Text == nil {
				memory.Entries = slices.Delete(memory.Entries, index, index+1)
				return nil
			}
			entry := &memory.Entries[index]
			if entry.Kind != harnessMemoryPreference || len(*edit.Text)+len(entry.Why)+len(entry.How) > settings.MemoryPreferenceByteCount || strings.TrimSpace(*edit.Text) == "" {
				return errHarnessMemoryInvalid
			}
			entry.Text = *edit.Text
			return self.redact(entry)
		default:
			return errHarnessMemoryInvalid
		}
		return nil
	})
}

// Redacts entries in place for the receipt. A checked run can append only to the vault its prompt opened with. Disabling
// memory on another device or changing networks while a prompt runs cancels admission. A run's own write, so over
// versions that weren't read it reads on for settings.MemoryReadTime, and answers errHarnessMemoryNotRead where that
// isn't enough.
func (self *harnessMemoryStore) append(ctx context.Context, vault Id, entries []HarnessMemoryEntry, settings *HarnessSettings) error {
	if vault == (Id{}) || self.place.vaultId != vault || len(entries) == 0 || settings.MemoryRecordCount <= 0 {
		return errHarnessMemoryInvalid
	}
	notes := entries
	for i := range notes {
		if err := self.redact(&notes[i]); err != nil {
			return err
		}
		notes[i].boundRepair(settings.MemoryEvidenceByteCount, self.cut)
	}
	write := func() error {
		_, err := self.update(ctx, func(memory *HarnessMemory) error {
			if memory.isNotRead {
				return errHarnessMemoryNotRead
			}
			if memory.Disabled || memory.Vault != vault {
				return ErrHarnessConfigRefused
			}
			// a write whose answer was lost is tried again, and may be in
			added := slices.DeleteFunc(slices.Clone(notes), func(note HarnessMemoryEntry) bool {
				return slices.ContainsFunc(memory.Entries, func(entry HarnessMemoryEntry) bool { return entry.Id == note.Id })
			})
			memory.Entries = slices.Concat(added, memory.Entries)
			memory.Entries = harnessJoinRepairs(memory.Entries, settings.MemoryRecordCount)
			return nil
		})
		return err
	}
	if err := write(); !errors.Is(err, errHarnessMemoryNotRead) {
		return err
	}
	if err := self.readOn(ctx, settings.MemoryReadTime); err != nil {
		return err
	}
	return write()
}

// Reads the memory's versions on until one that counts is found or none stands, for at most readTime. What was read is
// kept, so the next try goes on from there.
func (self *harnessMemoryStore) readOn(ctx context.Context, readTime time.Duration) error {
	readCtx, cancel := context.WithTimeout(ctx, readTime)
	defer cancel()
	for below := uint64(math.MaxUint64); readCtx.Err() == nil; {
		read, err := self.current(readCtx, self)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case readCtx.Err() != nil:
			return errHarnessMemoryNotRead
		case err != nil:
			return err
		case read.Source != MemberHarnessConfigSourceNotReadToEnd:
			return nil
		case below <= read.OlderBelow:
			// the server gives nothing more now
			return errHarnessMemoryNotRead
		}
		below = read.OlderBelow
	}
	return errors.Join(ctx.Err(), errHarnessMemoryNotRead)
}

// The member-only memory view and its version-checked edits share one
// confirmed daemon method. An absent Edit means read.
const HarnessDaemonMethodMemory = "harness.memory"

// The daemon resolves the network before checking the member's authority.
type HarnessMemoryParams struct {
	Network string             `json:"network,omitempty"`
	Edit    *HarnessMemoryEdit `json:"edit,omitempty"`
	// Reads the notes below this version instead: see HarnessMemoryBelow. Not beside Edit.
	Below uint64 `json:"below,omitempty"`
}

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
	"slices"
	"strings"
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

// Vault and redactor are resolved for a single operation.
type harnessMemoryStore struct {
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
	return &harnessMemoryStore{write: self.writeHarnessMemory, store: store, place: place, redactor: spool.Redactor()}, nil
}

func harnessMemoryPlace(store *MemberHarnessConfig) (*memberHarnessConfigPlace, error) {
	place, missing, err := store.place()
	if err != nil {
		return nil, err
	}
	if missing != nil && missing.Source == MemberHarnessConfigSourceMissing {
		return nil, errHarnessMemoryUnopened
	}
	if missing != nil || place == nil {
		return nil, ErrHarnessConfigNoVault
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, ErrHarnessConfigRefused
	}
	return place, nil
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
	memory.Vault, memory.Version = read.VaultId, read.Version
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
	if err != nil && (gkmLeafWaits(err) || errors.Is(err, ErrEvsRepoKeying)) {
		return nil, fmt.Errorf("%w: %w", ErrHarnessMemoryWaiting, err)
	}
	return memory, err
}

// The memory as a run recalls it, from the state this device holds, with no wait for a newer one.
func (self *Sidecar) recallHarnessMemory(ctx context.Context) (*HarnessMemory, error) {
	storage, err := self.memoryStore()
	if err != nil {
		return nil, err
	}
	read, err := self.readHarnessMemberFile(ctx, storage.store, storage.place, harnessMemoryPath)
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

// Redact each text separately before any bytes can enter durable storage.
func (self *harnessMemoryStore) redact(entry *HarnessMemoryEntry) error {
	if self.redactor == nil {
		return ErrHarnessConfigUnavailable
	}
	for _, field := range entry.memoryFields() {
		if *field == "" {
			continue
		}
		clean, _ := self.redactor.Redact([]byte(*field))
		*field = string(clean)
	}
	return nil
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
		}
		memory.Vault, memory.Version = Id{}, 0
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
	if storage.saving, err = storage.savingOf(confirmation, edit); err != nil {
		return nil, err
	}
	return storage.edit(ctx, edit, DefaultHarnessSettings())
}

// The edit as the person confirms it: another text for a note, or memory switched on again.
func (self *harnessMemoryStore) savingOf(confirmation *MemberHarnessConfigUpdateArgs, edit *HarnessMemoryEdit) (*harnessSaving, error) {
	content, err := json.Marshal(edit)
	if err != nil {
		return nil, err
	}
	saving := &harnessSaving{args: confirmation, save: HarnessSaveMemoryOn, content: content}
	if edit != nil && edit.Text != nil {
		saving.save = HarnessSaveMemoryText
	}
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

// Redacts entries in place for the receipt. A checked run can append only to the vault it read. Disabling memory on
// another device or changing networks while a prompt runs cancels admission.
func (self *harnessMemoryStore) append(ctx context.Context, vault Id, entries []HarnessMemoryEntry, settings *HarnessSettings) error {
	if vault == (Id{}) || self.place.vaultId != vault || len(entries) == 0 || settings.MemoryRecordCount <= 0 {
		return errHarnessMemoryInvalid
	}
	notes := entries
	for i := range notes {
		if err := self.redact(&notes[i]); err != nil {
			return err
		}
		notes[i].boundRepair(settings.MemoryEvidenceByteCount)
	}
	_, err := self.update(ctx, func(memory *HarnessMemory) error {
		if memory.Disabled || memory.Vault != vault {
			return ErrHarnessConfigRefused
		}
		memory.Entries = slices.Concat(notes, memory.Entries)
		memory.Entries = harnessJoinRepairs(memory.Entries, settings.MemoryRecordCount)
		return nil
	})
	return err
}

// The member-only memory view and its version-checked edits share one
// confirmed daemon method. An absent Edit means read.
const HarnessDaemonMethodMemory = "harness.memory"

// The daemon resolves the network before checking the member's authority.
type HarnessMemoryParams struct {
	Network string             `json:"network,omitempty"`
	Edit    *HarnessMemoryEdit `json:"edit,omitempty"`
}

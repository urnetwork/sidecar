//go:build !ios_extension && !sidecar_http

// Memory (§31.12 and §33.7) lives in a separate versioned member-vault file.
// The same member writer checks, alarm, authenticated read and conditional
// head update as harness/config.json apply. Tools cannot write harness/.
// A model has no API to edit a previous entry or enable storage.
package sidecar

import (
	"context"
	"encoding/json"
	"errors"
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

// A malformed memory entry never supplies text to an agent.
var errHarnessMemoryInvalid = errors.New("invalid or stale harness memory")

// Vault and redactor are resolved for a single operation.
type harnessMemoryStore struct {
	write    func(context.Context, *harnessMemoryStore, MemberHarnessConfigChange) (*MemberHarnessConfigRead, error)
	store    *MemberHarnessConfig
	place    *memberHarnessConfigPlace
	redactor *Redactor
}

// Require the reading device to be an ordinary consented member device.
func (self *Sidecar) memoryStore() (*harnessMemoryStore, error) {
	store, err := self.MemberHarnessConfig()
	if err != nil {
		return nil, err
	}
	place, missing, err := store.place()
	if err != nil {
		return nil, err
	}
	if missing != nil || place == nil {
		return nil, ErrHarnessConfigNoVault
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, ErrHarnessConfigRefused
	}
	spool, err := self.Spool()
	if err != nil {
		return nil, err
	}
	return &harnessMemoryStore{write: self.writeHarnessMemory, store: store, place: place, redactor: spool.Redactor()}, nil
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

// The member's current private view. An unopened vault has no memory.
func (self *Sidecar) HarnessMemory(ctx context.Context) (*HarnessMemory, error) {
	storage, err := self.memoryStore()
	if err != nil {
		return nil, err
	}
	read, err := self.readHarnessMemberFile(ctx, storage.store, storage.place, harnessMemoryPath)
	if err != nil {
		return nil, err
	}
	return harnessReadMemory(read)
}

// Redact each text separately before any bytes can enter durable storage.
func (self *harnessMemoryStore) redact(entry *HarnessMemoryEntry) error {
	if self.redactor == nil {
		return ErrHarnessConfigUnavailable
	}
	for _, field := range []*string{&entry.Text, &entry.Why, &entry.How, &entry.PassedCheck} {
		clean, _ := self.redactor.Redact([]byte(*field))
		*field = string(clean)
	}
	return nil
}

// One typed transaction. The closure runs again on a competing device's write.
func (self *harnessMemoryStore) update(ctx context.Context, change func(*HarnessMemory) error) (*HarnessMemory, error) {
	read, err := self.write(ctx, self, func(read *MemberHarnessConfigRead) ([]*MemberHarnessConfigEdit, error) {
		memory, err := harnessReadMemory(read)
		if err != nil {
			return nil, err
		}
		if err := change(memory); err != nil {
			return nil, err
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
	return harnessReadMemory(read)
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
	if !storage.place.authority.ApprovalCapable(storage.place.sidecarId) {
		return nil, ErrHarnessConfigRefused
	}
	return storage.edit(ctx, edit, DefaultHarnessSettings())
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

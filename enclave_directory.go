//go:build !ios_extension && !sidecar_http

// The member's enclave directory (§11.7). A name belongs to the settings, including while a stopped
// enclave has no admission. A directory entry only proposes a path. Each file goes through the same
// writer and history judgments as a provisioning read before its name can select an enclave.

package sidecar

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/urnetwork/sidecar/protocol"
)

var (
	// No current settings have that name.
	ErrEnclaveNameMissing = errors.New("no enclave has that name in this member's settings")
	// Selecting by traversal order could act on a different enclave.
	ErrEnclaveNameAmbiguous = errors.New("more than one enclave has that name in this member's settings")
)

// The sponsor's device store, using the same authority and vault as the member's harness config.
func (self *Sidecar) EnclaveSettingsStore() (*EnclaveSettingsStore, error) {
	models, err := self.models()
	if err != nil {
		return nil, err
	}
	return models.enclaves, nil
}

// The name in the member's own settings, "" where this member did not start the enclave.
func (self *Sidecar) computeEnclaveName(ctx context.Context, enclaveId Id) (string, error) {
	store, err := self.EnclaveSettingsStore()
	if err != nil {
		return "", err
	}
	read, err := store.Read(ctx, enclaveId)
	if err != nil || read.File == nil {
		return "", err
	}
	return read.File.Name, nil
}

// The directory read available on an EvsRepo. A store with only file access cannot resolve names.
type enclaveDirectoryVault interface {
	List(ctx context.Context, args *EvsReadArgs) (*EvsListing, error)
}

// Visits the member's current files at one directory head. Callers discard all results on error.
// A removed file, an unrelated filename or an enclave's own write cannot add a name. Any push to the member's vault
// moves the head, so files read across one are dropped unvisited and the directory is read again.
func (self *EnclaveSettingsStore) walk(ctx context.Context, visit func(file *EnclaveSettingsFile) error) error {
	files, err := self.readDirectory(ctx)
	for reads := 1; errors.Is(err, ErrEnclaveSettingsConflict) && reads < self.settings.SettingsWalkMaxCount; reads++ {
		files, err = self.readDirectory(ctx)
	}
	if err != nil {
		return err
	}
	for _, file := range files {
		if err := visit(file); err != nil {
			return err
		}
	}
	return nil
}

// The member's current files, all at the head its listing has: ErrEnclaveSettingsConflict where a push moved it.
func (self *EnclaveSettingsStore) readDirectory(ctx context.Context) ([]*EnclaveSettingsFile, error) {
	place, err := self.place()
	if err != nil {
		return nil, err
	}
	if !place.authority.ConfigWriter(place.sidecarId, place.memberId) {
		return nil, ErrEnclaveSettingsWriter
	}
	vault, ok := place.vault.(enclaveDirectoryVault)
	if !ok {
		return nil, ErrEnclaveSettingsUnavailable
	}
	listing, err := vault.List(ctx, &EvsReadArgs{Path: strings.TrimSuffix(enclaveSettingsDirectory, "/"), Fresh: true})
	if errors.Is(err, ErrEvsPathAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if listing == nil || listing.Offline != nil {
		return nil, ErrEnclaveSettingsUnavailable
	}
	files := []*EnclaveSettingsFile{}
	for _, entry := range listing.Entries {
		if entry.Kind != protocol.EvsEntryKind_EVS_ENTRY_FILE {
			continue
		}
		name := string(entry.Name)
		id, err := ParseId(strings.TrimSuffix(name, ".json"))
		if err != nil || EnclaveSettingsPath(id) != enclaveSettingsDirectory+name {
			continue
		}
		read, err := self.readAt(ctx, place, id)
		if err != nil {
			return nil, err
		}
		if read.head != listing.HeadVersion {
			return nil, ErrEnclaveSettingsConflict
		}
		if read.File != nil {
			files = append(files, read.File)
		}
	}
	return files, nil
}

// The member's file of the enclave a reader knows by its tags, as readAt reads it. ErrEnclaveNameMissing where none of
// the member's files is that enclave's.
func (self *EnclaveSettingsStore) readTagged(ctx context.Context, enclave *AgentsEnclave) (*EnclaveSettingsRead, error) {
	place, err := self.place()
	if err != nil {
		return nil, err
	}
	if enclave == nil || enclave.SponsorId != place.memberId {
		return nil, ErrEnclaveNameMissing
	}
	var id Id
	if err := self.walk(ctx, func(file *EnclaveSettingsFile) error {
		if slices.Contains(enclave.TagIds, EnclaveIdTagAtom(file.EnclaveId)) {
			id = file.EnclaveId
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if id == (Id{}) {
		return nil, ErrEnclaveNameMissing
	}
	return self.readAt(ctx, place, id)
}

// The unique id behind a saved name. Never interpret the name itself as an id.
func (self *EnclaveSettingsStore) ResolveName(ctx context.Context, name string) (Id, error) {
	if strings.TrimSpace(name) == "" {
		return Id{}, ErrEnclaveNameMissing
	}
	var id Id
	err := self.walk(ctx, func(file *EnclaveSettingsFile) error {
		if file.Name == name {
			if id != (Id{}) {
				return ErrEnclaveNameAmbiguous
			}
			id = file.EnclaveId
		}
		return nil
	})
	if err != nil {
		return Id{}, err
	}
	if id == (Id{}) {
		return Id{}, ErrEnclaveNameMissing
	}
	return id, nil
}

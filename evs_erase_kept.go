//go:build !sidecar_http && !ios_extension

// The ERASEs this device holds of each repo, for an import (§11.12's residual row; §11.13.1's older row; D-EVS-79): an
// export older than an ERASE brings the erased keys back with it, so each device keeps, beside its pins, every ERASE it
// committed or read with the keys it named, and applies again the ones the export predates.
//
//	keep     erasures/<repo_id>/<version>, one file an ERASE, once it committed here (EvsRepo.Erase, the record's
//	         writer) or a read of the repo's erasure ref verified it (EvsRepo.ReadErasures)
//	due      as an import lowers the repo's pins (evs_imported.go), and before any falls, each ERASE past the version of
//	         the erasure ref the export held moves to erasures-due/<repo_id>/. A repo the import holds no erasure ref of
//	         has all of them due. The store in use numbers its ERASEs anew, so an ERASE that still waits from an earlier
//	         import may have the number of another that falls due: each keeps a file of its own, and both go
//	again    then StorageImportResidual.Reapply sends them to the store in use, oldest first, before the read that met
//	         the import returns; each is destroyed again, or found gone. What fails, for a holder that is away, is tried
//	         again at a read of the repo ImportedAgainInterval later, until all went. A device that is no repo admin
//	         cannot send an ERASE: it keeps them, and sends them once it is one; every admin that held one sends it, and
//	         two that send the same do no harm
//
// A held ERASE names slots and key indexes, which open nothing, and the note its eraser sealed for every reader.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// One held ERASE, as its file has it.
type evsHeldErasure struct {
	Version    uint64              `json:"version"`
	ErasureId  Id                  `json:"erasure_id"`
	Complete   bool                `json:"complete,omitempty"`
	Completion bool                `json:"completion,omitempty"`
	Keys       []*evsHeldErasedKey `json:"keys"`
	Note       []byte              `json:"note,omitempty"`
}

// One key a held ERASE named: its slot, and which of the slot's keys.
type evsHeldErasedKey struct {
	SlotId   Id     `json:"slot_id"`
	KeyIndex uint16 `json:"key_index"`
}

// Gives the client and the import their keep, due and again rows (see the file header).
func init() {
	evsErasureHeld = holdEvsErasures
	evsImportedErasuresDue = dueEvsErasures
	evsImportedErasuresAgain = reapplyEvsErasures
}

// The file of one held ERASE under directory, its version padded so that a listing reads oldest first.
func evsErasureFileName(directory string, repoId Id, version uint64) string {
	return fmt.Sprintf("%s%s/%020d", directory, repoId, version)
}

// The file of another ERASE of a version that waits already, of an earlier import's store: the count-th beside it.
func evsErasureFileNameBeside(name string, count int) string {
	if count == 0 {
		return name
	}
	return fmt.Sprintf("%s-%d", name, count)
}

// One held ERASE's file.
type evsErasureFile struct {
	name    string
	version uint64
}

// The keep row. What cannot be kept is logged: the ERASE itself stands.
func holdEvsErasures(client *EvsClient, repoId Id, erasures []*EvsErasure) {
	if client.pins == nil || len(erasures) == 0 {
		return
	}
	if err := client.pins.holdErasures(repoId, erasures); err != nil {
		client.log.Warningf("[evs]%d erasures of repo %s are not held for an import: %v", len(erasures), repoId, err)
	}
}

// Writes each of erasures this device does not hold yet, one file an ERASE.
func (self *EvsPinStore) holdErasures(repoId Id, erasures []*EvsErasure) error {
	self.erasureLock.Lock()
	defer self.erasureLock.Unlock()
	held := self.repoIdHeldErasures[repoId]
	if held == nil {
		files, err := self.erasureFiles(evsHeldErasureDirectory, repoId)
		if err != nil {
			return err
		}
		held = map[uint64]bool{}
		for _, file := range files {
			held[file.version] = true
		}
		self.repoIdHeldErasures[repoId] = held
	}
	for _, erasure := range erasures {
		if erasure.Version == 0 || held[erasure.Version] {
			continue
		}
		one := &evsHeldErasure{
			Version: erasure.Version, ErasureId: erasure.ErasureId, Complete: erasure.Complete, Completion: erasure.Completion, Note: erasure.Note,
		}
		for _, key := range erasure.Keys {
			one.Keys = append(one.Keys, &evsHeldErasedKey{SlotId: key.SlotId, KeyIndex: key.KeyIndex})
		}
		data, err := json.Marshal(one)
		if err != nil {
			return err
		}
		if err := self.writeFile(evsErasureFileName(evsHeldErasureDirectory, repoId, erasure.Version), data); err != nil {
			return err
		}
		held[erasure.Version] = true
	}
	return nil
}

// The files held in directory, the oldest version first.
func (self *EvsPinStore) erasureFiles(directory string, repoId Id) ([]evsErasureFile, error) {
	prefix := directory + repoId.String() + "/"
	entries, err := self.store.List(prefix)
	if err != nil {
		return nil, err
	}
	files := []evsErasureFile{}
	for _, entry := range entries {
		number, _, _ := strings.Cut(strings.TrimPrefix(entry.Name, prefix), "-")
		version, err := strconv.ParseUint(number, 10, 64)
		if err != nil {
			continue
		}
		files = append(files, evsErasureFile{name: entry.Name, version: version})
	}
	slices.SortFunc(files, func(a evsErasureFile, b evsErasureFile) int {
		return cmp.Or(cmp.Compare(a.version, b.version), cmp.Compare(a.name, b.name))
	})
	return files, nil
}

// The ERASEs held in directory, oldest first.
func (self *EvsPinStore) erasures(directory string, repoId Id) ([]*EvsErasure, error) {
	files, err := self.erasureFiles(directory, repoId)
	if err != nil {
		return nil, err
	}
	return self.erasuresOf(files)
}

// The ERASEs files hold, in their order.
func (self *EvsPinStore) erasuresOf(files []evsErasureFile) ([]*EvsErasure, error) {
	erasures := []*EvsErasure{}
	for _, file := range files {
		data, err := self.readFile(file.name)
		if err != nil {
			return nil, err
		}
		one := &evsHeldErasure{}
		if err := json.Unmarshal(data, one); err != nil {
			return nil, fmt.Errorf("%w: a held erasure does not parse", ErrSidecarStoreFailed)
		}
		erasure := &EvsErasure{Version: file.version, ErasureId: one.ErasureId, Complete: one.Complete, Completion: one.Completion, Note: one.Note}
		for _, key := range one.Keys {
			erasure.Keys = append(erasure.Keys, &EvsErasedKey{SlotId: key.SlotId, KeyIndex: key.KeyIndex})
		}
		erasures = append(erasures, erasure)
	}
	return erasures, nil
}

// The due row, for an import whose erasure ref ends at version. A stop part way moves the rest again.
func dueEvsErasures(client *EvsClient, repoId Id, version uint64) error {
	pins := client.pins
	pins.erasureLock.Lock()
	defer pins.erasureLock.Unlock()
	held, err := pins.erasures(evsHeldErasureDirectory, repoId)
	if err != nil {
		return err
	}
	residual := &StorageImportResidual{heads: map[[2]Id]uint64{{repoId, EvsErasureRefId(repoId)}: version}}
	for _, erasure := range residual.Due(repoId, held) {
		name := evsErasureFileName(evsHeldErasureDirectory, repoId, erasure.Version)
		data, err := pins.readFile(name)
		if err != nil {
			return err
		}
		if err := pins.writeDueErasure(repoId, erasure.Version, data); err != nil {
			return err
		}
		if err := pins.store.Remove(name); err != nil {
			return err
		}
	}
	// the store in use takes the same versions anew
	delete(pins.repoIdHeldErasures, repoId)
	delete(pins.repoIdDueErasures, repoId)
	return nil
}

// Writes one due ERASE's file, data, beside any that waits under its version from an earlier import. One moved before a
// stop part way is the same file again.
func (self *EvsPinStore) writeDueErasure(repoId Id, version uint64, data []byte) error {
	first := evsErasureFileName(evsDueErasureDirectory, repoId, version)
	for count := 0; ; count += 1 {
		name := evsErasureFileNameBeside(first, count)
		waiting, err := self.readFile(name)
		switch {
		case errors.Is(err, ErrSidecarStoreAbsent):
			return self.writeFile(name, data)
		case err != nil:
			return err
		case bytes.Equal(waiting, data):
			return nil
		}
	}
}

// The again row: false where nothing is due, another read sends them, or it is too soon.
func reapplyEvsErasures(ctx context.Context, client *EvsClient, repoId Id) {
	pins := client.pins
	due := func() *evsDueErasures {
		pins.stateLock.Lock()
		defer pins.stateLock.Unlock()
		lost := slices.ContainsFunc(pins.repoIdImports[repoId], func(taken *EvsImportTaken) bool { return 0 < len(taken.Losses) })
		if !lost || slices.ContainsFunc(pins.repoIdImports[repoId], func(taken *EvsImportTaken) bool { return !taken.Settled }) {
			return nil
		}
		due := pins.repoIdDueErasures[repoId]
		if due == nil {
			due = &evsDueErasures{}
			pins.repoIdDueErasures[repoId] = due
		}
		if due.done || due.running || client.clock.Now().Before(due.next) {
			return nil
		}
		due.running = true
		return due
	}()
	if due == nil {
		return
	}
	done, err := client.reapplyErasures(ctx, repoId)
	if err != nil {
		client.log.Warningf("[evs]the erasures of repo %s that its import predates are not all sent again: %v", repoId, err)
	}
	pins.stateLock.Lock()
	defer pins.stateLock.Unlock()
	due.running, due.done, due.next = false, done, client.clock.Now().Add(client.settings.ImportedAgainInterval)
}

// Sends every due ERASE again and lets it go. True once none is left.
func (self *EvsClient) reapplyErasures(ctx context.Context, repoId Id) (bool, error) {
	files, err := self.pins.erasureFiles(evsDueErasureDirectory, repoId)
	if err != nil || len(files) == 0 {
		return err == nil, err
	}
	erasures, err := self.pins.erasuresOf(files)
	if err != nil {
		return false, err
	}
	state, err := self.verifier.config()
	if err != nil {
		return false, err
	}
	identity := self.args.Identity()
	if identity == nil || !EvsRepoAdminIn(state, repoId, identity.SidecarId) {
		return false, errors.New("this device is no admin of the repo, and holds them until it is")
	}
	// all of them are past the export, whatever the store in use holds by now
	residual := &StorageImportResidual{heads: map[[2]Id]uint64{}}
	count, err := residual.Reapply(ctx, self.Repo(repoId), erasures)
	if err != nil {
		return false, err
	}
	for _, file := range files {
		if err := self.pins.store.Remove(file.name); err != nil {
			return false, err
		}
	}
	self.log.Infof("[evs]%d erasures of repo %s that its import predates went again, %d of them anew", len(erasures), repoId, count)
	return true, nil
}

//go:build !sidecar_http && !ios_extension

// The ERASEs this device holds of each repo, for an import (§11.12's residual row; §11.13.1's older row; D-EVS-79): an
// export older than an ERASE brings the erased keys back with it, so each device keeps, beside its pins, every ERASE it
// committed or read with the keys it named, and applies again the ones the export predates.
//
//	keep     erasures/<repo_id>/<version>-<what it erased>, one file an ERASE, once it committed here (EvsRepo.Erase, the
//	         record's writer) or a read of the repo's erasure ref verified it (EvsRepo.ReadErasures). A store brought
//	         back takes the versions past its export anew, so two ERASEs of one version are both kept
//	due      as an import is settled (evs_imported.go), and before any pin falls, each ERASE past the version of the
//	         erasure ref the export held moves to erasures-due/<repo_id>/. A repo the import holds no erasure ref of has
//	         all of them due. An ERASE raises no pin before a read of its ref, so one may be due where no pin falls.
//	         Each store numbers its ERASEs past its own export's, so after an earlier import a held one's version tells
//	         nothing past where that export ended: each past the lowest end of all of them is due
//	again    then StorageImportResidual.Reapply sends them to the store in use, oldest first, before the read that met
//	         the import returns; each is destroyed again, or found gone. What fails, for a holder that is away, is tried
//	         again at a read of the repo ImportedAgainInterval later, until all went. A device that is no repo admin
//	         cannot send an ERASE: it keeps them, and sends them once it is one; every admin that held one sends it, and
//	         two that send the same do no harm
//	held     one that went is held again as it was, whatever it found: a second export brought in, taken between the
//	         first and the ERASE, has the keys that the first lacked, and one as old as the first brings back those that
//	         another device destroyed before this one
//
// The files change hands under erasureLock, which is not held while an ERASE is sent: a second send of the same repo, or
// an import being settled, reads them meanwhile.
//
// A held ERASE names slots and key indexes, which open nothing, and the note its eraser sealed for every reader.

package sidecar

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The bytes of a held ERASE's digest its file's name shows, which tell two ERASEs of one version apart.
const evsHeldErasureDigestByteCount = 8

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

// The file name of a held ERASE in its repo's directory: its version, padded so that a listing reads oldest first, and a
// digest of what it erased, by which the ERASE as sent and as read is one file.
func evsErasureFileName(erasure *EvsErasure) string {
	keys := []EvsErasedKey{}
	for _, key := range erasure.Keys {
		keys = append(keys, *key)
	}
	slices.SortFunc(keys, func(a EvsErasedKey, b EvsErasedKey) int {
		return cmp.Or(a.SlotId.Cmp(b.SlotId), cmp.Compare(a.KeyIndex, b.KeyIndex))
	})
	erased := erasure.ErasureId.Bytes()
	if erasure.Complete {
		erased = append(erased, 1)
	} else {
		erased = append(erased, 0)
	}
	for _, key := range slices.Compact(keys) {
		erased = binary.BigEndian.AppendUint16(append(erased, key.SlotId[:]...), key.KeyIndex)
	}
	digest := sha256.Sum256(erased)
	return fmt.Sprintf("%020d-%x", erasure.Version, digest[:evsHeldErasureDigestByteCount])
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
	if err := self.bind(); err != nil {
		return err
	}
	self.erasureLock.Lock()
	defer self.erasureLock.Unlock()
	directory := evsHeldErasureDirectory + repoId.String() + "/"
	held := self.repoIdHeldErasures[repoId]
	if held == nil {
		names, err := self.erasureNames(directory)
		if err != nil {
			return err
		}
		held = map[string]bool{}
		for _, name := range names {
			held[name] = true
		}
		self.repoIdHeldErasures[repoId] = held
	}
	for _, erasure := range erasures {
		name := evsErasureFileName(erasure)
		if erasure.Version == 0 || held[name] {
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
		if err := self.writeFile(directory+name, data); err != nil {
			return err
		}
		held[name] = true
	}
	return nil
}

// The names of the ERASEs' files in directory, a repo's own, oldest first.
func (self *EvsPinStore) erasureNames(directory string) ([]string, error) {
	entries, err := self.store.List(directory)
	if err != nil {
		return nil, err
	}
	names := []string{}
	for _, entry := range entries {
		name := strings.TrimPrefix(entry.Name, directory)
		version, _, _ := strings.Cut(name, "-")
		if _, err := strconv.ParseUint(version, 10, 64); err != nil {
			continue
		}
		names = append(names, name)
	}
	slices.Sort(names)
	return names, nil
}

// The ERASE the file name holds.
func (self *EvsPinStore) erasureOf(name string) (*EvsErasure, error) {
	data, err := self.readFile(name)
	if err != nil {
		return nil, err
	}
	one := &evsHeldErasure{}
	if err := json.Unmarshal(data, one); err != nil {
		return nil, fmt.Errorf("%w: a held erasure does not parse", ErrSidecarStoreFailed)
	}
	erasure := &EvsErasure{Version: one.Version, ErasureId: one.ErasureId, Complete: one.Complete, Completion: one.Completion, Note: one.Note}
	for _, key := range one.Keys {
		erasure.Keys = append(erasure.Keys, &EvsErasedKey{SlotId: key.SlotId, KeyIndex: key.KeyIndex})
	}
	return erasure, nil
}

// The ERASEs held of a repo in directory, oldest first.
func (self *EvsPinStore) erasures(directory string, repoId Id) ([]*EvsErasure, error) {
	directory += repoId.String() + "/"
	names, err := self.erasureNames(directory)
	if err != nil {
		return nil, err
	}
	erasures := []*EvsErasure{}
	for _, name := range names {
		erasure, err := self.erasureOf(directory + name)
		if err != nil {
			return nil, err
		}
		erasures = append(erasures, erasure)
	}
	return erasures, nil
}

// The due row, for an import whose erasure ref ends at version. A stop part way moves the rest again.
func dueEvsErasures(client *EvsClient, repoId Id, version uint64) error {
	pins := client.pins
	if _, before, imported, err := pins.importedErasures(repoId); err != nil {
		return err
	} else if imported {
		version = min(version, before)
	}
	pins.erasureLock.Lock()
	defer pins.erasureLock.Unlock()
	heldDirectory, dueDirectory := evsHeldErasureDirectory+repoId.String()+"/", evsDueErasureDirectory+repoId.String()+"/"
	names, err := pins.erasureNames(heldDirectory)
	if err != nil {
		return err
	}
	residual := &StorageImportResidual{heads: map[[2]Id]uint64{{repoId, EvsErasureRefId(repoId)}: version}}
	for _, name := range names {
		erasure, err := pins.erasureOf(heldDirectory + name)
		if err != nil {
			return err
		}
		if !residual.Predates(repoId, erasure) {
			continue
		}
		data, err := pins.readFile(heldDirectory + name)
		if err != nil {
			return err
		}
		if err := pins.writeFile(dueDirectory+name, data); err != nil {
			return err
		}
		if err := pins.store.Remove(heldDirectory + name); err != nil {
			return err
		}
	}
	// the store in use takes the same versions anew
	delete(pins.repoIdHeldErasures, repoId)
	pins.dueErasuresAnew(repoId)
	return nil
}

// The again row: false where nothing is due, another read sends them, or it is too soon.
func reapplyEvsErasures(ctx context.Context, client *EvsClient, repoId Id) {
	pins := client.pins
	if !pins.bound.Load() {
		// not opened yet: no import it settled is known, and a later read sends what is due
		return
	}
	due := func() *evsDueErasures {
		pins.stateLock.Lock()
		defer pins.stateLock.Unlock()
		imports := pins.repoIdImports[repoId]
		if len(imports) == 0 || slices.ContainsFunc(imports, func(taken *EvsImportTaken) bool { return !taken.Settled }) {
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
	done, err := client.reapplyErasures(ctx, repoId, due)
	if err != nil {
		client.log.Warningf("[evs]the erasures of repo %s that its import predates are not all sent again: %v", repoId, err)
	}
	pins.stateLock.Lock()
	defer pins.stateLock.Unlock()
	due.running, due.done, due.next = false, done, client.clock.Now().Add(client.settings.ImportedAgainInterval)
}

// The due ERASEs of a repo, oldest first, and their files' names.
func (self *EvsPinStore) dueErasures(repoId Id) ([]string, []*EvsErasure, error) {
	self.erasureLock.Lock()
	defer self.erasureLock.Unlock()
	names, err := self.erasureNames(evsDueErasureDirectory + repoId.String() + "/")
	if err != nil {
		return nil, nil, err
	}
	erasures, err := self.erasures(evsDueErasureDirectory, repoId)
	if err != nil {
		return nil, nil, err
	}
	return names, erasures, nil
}

// The held row: the due ERASEs of names, which the send of due sent, are held as before. Where another import was settled
// since, or the repo let go, they stay as that left them: they may have gone to the store before it.
func (self *EvsPinStore) holdSentErasures(repoId Id, due *evsDueErasures, names []string) error {
	self.erasureLock.Lock()
	defer self.erasureLock.Unlock()
	anew := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.repoIdDueErasures[repoId] != due
	}()
	if anew {
		return nil
	}
	heldDirectory, dueDirectory := evsHeldErasureDirectory+repoId.String()+"/", evsDueErasureDirectory+repoId.String()+"/"
	// the names are listed again at the next ERASE kept
	defer delete(self.repoIdHeldErasures, repoId)
	for _, name := range names {
		data, err := self.readFile(dueDirectory + name)
		if err != nil {
			return err
		}
		if err := self.writeFile(heldDirectory+name, data); err != nil {
			return err
		}
		if err := self.store.Remove(dueDirectory + name); err != nil {
			return err
		}
	}
	return nil
}

// Sends every ERASE of due again and holds it as before. True once none is left.
func (self *EvsClient) reapplyErasures(ctx context.Context, repoId Id, due *evsDueErasures) (bool, error) {
	names, erasures, err := self.pins.dueErasures(repoId)
	if err != nil || len(names) == 0 {
		return err == nil, err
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
	if err := self.pins.holdSentErasures(repoId, due, names); err != nil {
		return false, err
	}
	self.log.Infof("[evs]%d erasures of repo %s that its import predates went again, %d of them anew", len(erasures), repoId, count)
	return true, nil
}

//go:build !ios_extension

// The saved logins an export of a mailbox leaves out (§11.12's export row, §15.8; mail_vault_gate.go): every file under
// vault/, of the newest version and of every older one, as .ur-index/ is left out. No tree names one, and none of
// their contents, stubs or pointers is written, so the repository holds no object of one either. The export says that
// it left them out, and how many stand (EvsExportedRef.Logins).
//
// A file is a login's by its place. One moved out of vault/ is left out as well: a later version at another path with
// a login's file id or git oid, both sealed in the entry's fields, which are opened with none of its content read. A
// file that stood elsewhere before it came into vault/ was no login then, and its older versions stay.
//
// A version whose entry evs withholds, dropped while small enough to stand in its entry, has no fields to open. Under
// vault/, or after any login, it may be a login or a copy of one, and what it was could no longer be found elsewhere:
// the export stops and says so.

package sidecar

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/urnetwork/sidecar/protocol"
)

// What an export of a mailbox's ref saw of the logins it leaves out. Not safe for concurrent use.
type evsExportLogins struct {
	// the token paths of the files that stand, and whether there ever was one
	standing map[string]bool
	seen     bool
	// every file id and git oid a login's file had
	fileIds map[string]bool
	oids    map[string]bool
}

// The logins of repo's export, nil for a repo that is no mailbox.
func newEvsExportLogins(repo *EvsRepo) (*evsExportLogins, error) {
	mailbox, err := repo.isMailbox()
	if err != nil || !mailbox {
		return nil, err
	}
	return &evsExportLogins{standing: map[string]bool{}, fileIds: map[string]bool{}, oids: map[string]bool{}}, nil
}

// Whether change's file entry at pathNames is left out, its fields under fieldsKey noted if it is. ErrEvsExport for a
// withheld one that may be a login's.
func (self *evsExportLogins) take(change *EvsCheckedChange, pathNames [][]byte, entry *protocol.EvsEntryVersion, fieldsKey *EvsManifestKey) (bool, error) {
	if self == nil {
		return false, nil
	}
	tokenPath, inVault := change.TokenPath, bytes.Equal(pathNames[0], []byte(mailVaultFamily))
	if change.Elided() {
		if inVault || self.seen {
			return false, fmt.Errorf("%w: a file's deleted history may have held a saved login, so which other files of this mailbox hold it can't be told", ErrEvsExport)
		}
		return false, nil
	}
	var fields *protocol.EvsSealedFields
	var err error
	if entry.GetVersioning() == 0 {
		fields, err = EvsOpenFields(fieldsKey, entry.GetSealedFields())
	} else {
		fields, err = EvsOpenFieldsFormat2(fieldsKey, entry.GetSealedFields(), entry.GetVersioning())
	}
	if err != nil {
		return false, err
	}
	fileId, oid := string(fields.GetFileId()), string(fields.GetGitOid())
	if !inVault && !self.fileIds[fileId] && !self.oids[oid] {
		delete(self.standing, string(tokenPath.Bytes()))
		return false, nil
	}
	self.seen = true
	self.standing[string(tokenPath.Bytes())] = true
	self.fileIds[fileId], self.oids[oid] = true, true
	return true, nil
}

// A removal of tokenPath, and of what is under it.
func (self *evsExportLogins) remove(tokenPath EvsTokenPath) {
	if self == nil {
		return
	}
	prefix := string(tokenPath.Bytes())
	for key := range self.standing {
		if len(prefix) <= len(key) && key[:len(prefix)] == prefix {
			delete(self.standing, key)
		}
	}
}

// The ref's deletion: nothing stands.
func (self *evsExportLogins) clear() {
	if self != nil {
		self.standing = map[string]bool{}
	}
}

// Notes the version's entry for the drops' exactness check, which holds a drop's list to every version it passed.
func (self *evsExportFormat2) pass(statement *EvsVerifiedStatement, change *EvsCheckedChange, entry *protocol.EvsEntryVersion) {
	version := entry.GetVersion()
	if change.Elided() {
		version = change.elidedVersion(statement.Statement.Push)
	}
	self.replayed = append(self.replayed, &evsExportReplayed{commitVersion: statement.Version, version: &EvsDropReplayVersion{
		Epoch: max(1, statement.Statement.Push.GetPathEpoch()), TokenPath: slices.Clone(change.TokenPath), Version: version,
		EntrySha256: change.Change.GetEntrySha256(),
	}})
}

//go:build !ios_extension

// The saved logins an export of a mailbox leaves out (§11.12's export row, §15.8; mail_vault_gate.go): every file under
// vault/, of the newest version and of every older one, as .ur-index/ is left out. No tree names one, and none of
// their contents, stubs or pointers is written, so the repository holds no object of one either. The export says that
// it left them out, and how many stand (EvsExportedRef.Logins).
//
// A file is a login's by its place. One moved out of vault/ is left out as well: a later version at another path with
// a login's file id or git oid, both sealed in the entry's fields, which are opened with none of its content read. An
// empty login's oid is no sign of it, since every empty file has that one. A file that stood elsewhere before it came
// into vault/ was no login then, and its older versions stay.
//
// A version whose entry evs withholds, dropped while small enough to stand in its entry, has no fields to open. From the
// first push that wrote under vault/ on, it may be a login or a copy of one, whose ids nothing else would tell, so what
// else holds it would be written as any other file. Such an export stops before it writes anything (ErrEvsExportLogin).

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"slices"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A mailbox evs withholds a version of that may have been a saved login. The words are for the person.
var ErrEvsExportLogin = errors.New("this mailbox can't be exported: part of its deleted history may have been a saved login, and it can't be told which other files still hold that login. Nothing is lost. Burner still opens the mailbox's mail and logins, ur evs export still takes every repo without such a history, and ur storage export, on the device that holds the network's storage, still saves this mailbox, sealed")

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

// ErrEvsExportLogin where evs withholds a version of head's that may have been a login, a mailbox's alone: one of the
// first push that wrote under vault/, or of a later one.
func (self *EvsRepo) checkExportLogins(ctx context.Context, scan *evsExportFormat2) error {
	if len(scan.elided) == 0 {
		return nil
	}
	mailbox, err := self.isMailbox()
	if err != nil || !mailbox {
		return err
	}
	// the scan ends before a second path epoch
	pathKey, err := newEvsReadKeys(self).path(ctx, 1)
	if err != nil {
		return err
	}
	vault, err := EvsPathToken(pathKey, EvsRootToken, []byte(mailVaultFamily))
	if err != nil {
		return err
	}
	loginVersion, written := scan.firstWritten[vault]
	if written && loginVersion <= scan.elided[len(scan.elided)-1].statement.Version {
		return ErrEvsExportLogin
	}
	return nil
}

// Notes the ids of the logins among a push's changes before any of them is judged: a copy made in the push that wrote or
// changed its login may stand before it in the signed order.
func (self *evsExportLogins) note(changes []*EvsCheckedChange, pathKey *EvsPathKey, fieldsKey *EvsManifestKey) error {
	if self == nil {
		return nil
	}
	vault, err := EvsPathTokens(pathKey, [][]byte{[]byte(mailVaultFamily)})
	if err != nil {
		return err
	}
	for _, change := range changes {
		inVault := change.TokenPath.HasPrefix(vault)
		if !change.WritesEntry() || change.Elided() || !inVault && len(self.fileIds) == 0 {
			continue
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil {
			return err
		}
		if entry.GetKind() == uint32(protocol.EvsEntryKind_EVS_ENTRY_DIRECTORY) {
			continue
		}
		fields, err := evsExportFields(entry, fieldsKey)
		if err != nil {
			return err
		}
		if inVault || self.fileIds[string(fields.GetFileId())] {
			self.hold(fields)
		}
	}
	return nil
}

// Notes a login's file by its ids. An empty one's oid is every empty file's, and tells no copy of it.
func (self *evsExportLogins) hold(fields *protocol.EvsSealedFields) {
	self.fileIds[string(fields.GetFileId())] = true
	if oid := fields.GetGitOid(); !bytes.Equal(oid, evsGitEmptyBlobOid[:]) {
		self.oids[string(oid)] = true
	}
}

// A file entry's fields under fieldsKey, of either format.
func evsExportFields(entry *protocol.EvsEntryVersion, fieldsKey *EvsManifestKey) (*protocol.EvsSealedFields, error) {
	if entry.GetVersioning() == 0 {
		return EvsOpenFields(fieldsKey, entry.GetSealedFields())
	}
	return EvsOpenFieldsFormat2(fieldsKey, entry.GetSealedFields(), entry.GetVersioning())
}

// Whether change's file entry at pathNames is left out, its fields under fieldsKey noted if it is. A withheld one is
// older than any login (checkExportLogins).
func (self *evsExportLogins) take(change *EvsCheckedChange, pathNames [][]byte, entry *protocol.EvsEntryVersion, fieldsKey *EvsManifestKey) (bool, error) {
	if self == nil || change.Elided() {
		return false, nil
	}
	tokenPath, inVault := change.TokenPath, bytes.Equal(pathNames[0], []byte(mailVaultFamily))
	fields, err := evsExportFields(entry, fieldsKey)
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
	self.hold(fields)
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

// Notes the version's entry for the drops' exactness check, which holds a drop's list to every version it passed: those
// the export writes nothing of among them.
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

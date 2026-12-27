// Migration evidence and replay files use the same authenticated network scope as the keychain.
package sidecar

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
)

// The proof, recovery and carry writers share their repo's deletion fence.
var gkmMigrationRecordLocks sync.Map

// Clients sharing a state directory share this fence, even if they have separate managers.
// Entries live only as long as a writer holds one. The directory has one owning process.
func lockGkmRepoRecords(repoId Id) func() {
	release := make(chan struct{})
	for {
		other, held := gkmMigrationRecordLocks.LoadOrStore(repoId, release)
		if !held {
			return func() { gkmMigrationRecordLocks.Delete(repoId); close(release) }
		}
		<-other.(chan struct{})
	}
}

// Under gkm's own namespace, where each store a move opens has its records (storage_migrate_clients.go).
const gkmMigrationSecretsPrefix = "migrate/"

// The keychain namespace of one such store, by its scope's digest in hex.
func gkmMigrationSecretsNamespace(scope string) string {
	return gkmUpkeepSecretsNamespace + "/" + gkmMigrationSecretsPrefix + scope
}

// A network's GKM client files under the same seal class as its MLS state. Clients composed with only a
// SidecarSecrets keep using that interface. A Sidecar supplies the sealed files through GkmGroupClientArgs.
type gkmClientRecords struct {
	files   SidecarStore
	secrets SidecarSecrets
}

// Native callers supply a matching keychain and store. The keychain can also identify its store
// when a legacy caller supplied only Secrets. A test adapter without either has its own namespace.
func newGkmClientRecords(networkId Id, store SidecarStore, secrets SidecarSecrets) (gkmClientRecords, error) {
	records := gkmClientRecords{secrets: secrets}
	if scoped, ok := secrets.(*keychainSecrets); ok {
		if networkId != (Id{}) && scoped.networkId != networkId {
			return gkmClientRecords{}, fmt.Errorf("%w: GKM keychain network", errInvalidSettings)
		}
		if store == nil {
			store = scoped.instance.Store(&scoped.networkId)
		}
		native, ok := store.(*sealedStore)
		// Derive the one canonical replay directory from the keychain namespace. A
		// caller-selected subdirectory would split a single set of pins and tombstones.
		if !ok || native.instance != scoped.instance || native.networkId == nil || *native.networkId != scoped.networkId ||
			native.scratch || native.directory != "" {
			return gkmClientRecords{}, fmt.Errorf("%w: GKM client store and keychain differ", errInvalidSettings)
		}
	} else if _, ok := store.(*sealedStore); ok {
		return gkmClientRecords{}, fmt.Errorf("%w: GKM client store has no matching keychain", errInvalidSettings)
	}
	if store != nil {
		directory := "gkm/client"
		// Migration clients of one network can hold independent logs with the same repo and generation.
		// Match the keychain namespace chosen by the caller, including migration scopes.
		if scoped, ok := secrets.(*keychainSecrets); ok && scoped.prefix != gkmUpkeepSecretsNamespace+"/" {
			digest := sha256.Sum256([]byte(scoped.prefix))
			directory += "/scope/" + hex.EncodeToString(digest[:])
		}
		files, err := store.Directory(directory, "gkm")
		if err != nil {
			return gkmClientRecords{}, err
		}
		records.files = files
	}
	return records, nil
}

// Reads one size-bounded record and authenticates it all, including the final seal.
func (self gkmClientRecords) read(name string, limit int) ([]byte, error) {
	var content []byte
	var err error
	if self.files == nil {
		content, err = self.secrets.Get(name)
	} else {
		var reader io.ReadCloser
		reader, err = self.files.Open(name)
		if err == nil {
			defer reader.Close()
			content, err = io.ReadAll(io.LimitReader(reader, int64(limit)+1))
		}
	}
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, ErrGkmKeyMissing
	}
	if err != nil {
		clear(content)
		return nil, err
	}
	if len(content) > limit {
		clear(content)
		return nil, fmt.Errorf("%w: a GKM client record exceeds its bound", ErrGkmMalformed)
	}
	return content, nil
}

// Replaces a replay record with an atomic sealed write.
func (self gkmClientRecords) write(name string, content []byte) error {
	if self.files == nil {
		return self.secrets.Put(name, content)
	}
	writer, err := self.files.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(content); err != nil {
		return err
	}
	return writer.Commit()
}

// Saved outside the erased subtree, so a pending writer cannot recreate it.
func gkmForgottenRecordName(repoId Id) string {
	return "forgotten/" + gkmPathId(repoId)
}

// The most logs one repo's shred marker names. A shred in one more marks every log.
const gkmForgottenLogMaxCount = 64

// The logs whose shred of a repo dropped its records here, each by its A_0: every one where a shred named none.
type gkmForgottenLogs struct {
	every bool
	logs  [][]byte
}

// Whether a shred in log dropped the repo here, or one in any log for records that name none.
func (self *gkmForgottenLogs) holds(log []byte) bool {
	return self.every || log == nil && 0 < len(self.logs) ||
		slices.ContainsFunc(self.logs, func(forgotten []byte) bool { return bytes.Equal(forgotten, log) })
}

// The repo's shred marker: the version alone for every log, else each log's A_0 after it.
func (self gkmClientRecords) forgottenLogs(repoId Id) (*gkmForgottenLogs, error) {
	forgotten := &gkmForgottenLogs{}
	if self.files == nil {
		return forgotten, nil
	}
	raw, err := self.read(gkmForgottenRecordName(repoId), 1+gkmForgottenLogMaxCount*sha256.Size)
	if errors.Is(err, ErrGkmKeyMissing) {
		return forgotten, nil
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 || raw[0] != gkmRecordVersion || (len(raw)-1)%sha256.Size != 0 {
		return nil, fmt.Errorf("%w: a GKM shred marker", ErrGkmMalformed)
	}
	forgotten.every = len(raw) == 1
	forgotten.logs = slices.Collect(slices.Chunk(raw[1:], sha256.Size))
	return forgotten, nil
}

// Marks the repo shredded in logs, nil for every log, beside what the marker names already. A marker that does not read
// lets nothing of the repo be written, so one for every log takes its place and the shred goes on.
func (self gkmClientRecords) markForgotten(repoId Id, logs [][]byte) error {
	forgotten, err := self.forgottenLogs(repoId)
	if err != nil {
		forgotten = &gkmForgottenLogs{every: true}
	}
	for _, log := range logs {
		if !forgotten.holds(log) {
			forgotten.logs = append(forgotten.logs, log)
		}
	}
	marker := []byte{gkmRecordVersion}
	if logs != nil && !forgotten.every && len(forgotten.logs) <= gkmForgottenLogMaxCount {
		marker = append(marker, bytes.Join(forgotten.logs, nil)...)
	}
	return self.write(gkmForgottenRecordName(repoId), marker)
}

// The log the repo's records are named of, by its A_0; nil where they name none yet (gkm_log.go).
func (self gkmClientRecords) log(repoId Id) ([]byte, error) {
	encoded, err := self.secrets.Get(gkmLogRecordName(repoId))
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if len(encoded) != 1+sha256.Size || encoded[0] != gkmRecordVersion {
		return nil, fmt.Errorf("%w: the log of a repo's records", ErrGkmMalformed)
	}
	return encoded[1:], nil
}

// Never reuse a proof or draft after a shred interrupted its removal. Records of another log than the repo was shredded
// in go on; those that name no log wait for none, since a cut shred leaves such.
func (self gkmClientRecords) checkForgotten(repoId Id) error {
	forgotten, err := self.forgottenLogs(repoId)
	if err != nil || !forgotten.holds(nil) {
		return err
	}
	log, err := self.log(repoId)
	if err != nil || !forgotten.holds(log) {
		return err
	}
	return ErrGkmKeyMissing
}

// checkForgotten for records of each of logs, before their name is written.
func (self gkmClientRecords) checkForgottenIn(repoId Id, logs ...[]byte) error {
	forgotten, err := self.forgottenLogs(repoId)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(logs, forgotten.holds) {
		return ErrGkmKeyMissing
	}
	return nil
}

// Native backends drop a subtree without first allocating every record name.
func (self gkmClientRecords) removePrefix(prefix string) error {
	if self.files == nil {
		names, err := self.secrets.List(prefix)
		if err != nil {
			return err
		}
		for _, name := range names {
			if err := self.secrets.Delete(name); err != nil {
				return err
			}
		}
		return nil
	}
	directory := strings.TrimSuffix(prefix, "/")
	if store, ok := self.files.(*sealedStore); ok {
		if removed, err := store.removeDirectory(directory); removed {
			return err
		}
	}
	files, err := self.files.List(directory + "/")
	if err != nil {
		return err
	}
	for _, file := range files {
		if err := self.files.Remove(file.Name); err != nil {
			return err
		}
	}
	return nil
}

// Erases a repo's evidence before its keychain pins disappear, shredded in logs, nil for every log. The caller judged
// that the records go with it. A native keychain removes every record in one swap. A legacy adapter retains the original
// pins-last order.
func (self gkmClientRecords) forget(repoId Id, logs [][]byte) error {
	defer lockGkmRepoRecords(repoId)()
	prefix := gkmRepoRecordName(repoId, "")
	if self.files != nil {
		if err := self.markForgotten(repoId, logs); err != nil {
			return err
		}
		if err := self.removePrefix(prefix); err != nil {
			return err
		}
	}
	if scoped, ok := self.secrets.(*keychainSecrets); ok {
		opened, err := scoped.instance.keychainFor(scoped.networkId)
		if err != nil {
			return err
		}
		return opened.updateRecords(keychainEdit{removePrefix: scoped.prefix + prefix})
	}
	names, err := self.secrets.List(prefix)
	if err != nil {
		return err
	}
	pinsName := gkmRepoRecordName(repoId, "pins")
	for _, name := range names {
		if name != pinsName {
			if err := self.secrets.Delete(name); err != nil {
				return err
			}
		}
	}
	return self.secrets.Delete(pinsName)
}

// Erases the repo from every namespace a move's clients opened beside this one (storageMigrationGroupClient), each with a
// marker of its own, so a move still running puts nothing back. A namespace whose records are of a log that is not among
// logs stays as it is, nil for every log. Records that name no log go with a shred in any: they are a ladder on its way
// from one log to another, or from before records named theirs. Only the network's own client does, not a move's.
func (self gkmClientRecords) forgetMoved(repoId Id, logs [][]byte) error {
	scoped, ok := self.secrets.(*keychainSecrets)
	if !ok || scoped.prefix != gkmUpkeepSecretsNamespace+"/" {
		return nil
	}
	names, err := scoped.List(gkmMigrationSecretsPrefix)
	if err != nil {
		return err
	}
	// sorted, so a namespace's names stand together
	last := ""
	for _, name := range names {
		scope, _, _ := strings.Cut(strings.TrimPrefix(name, gkmMigrationSecretsPrefix), "/")
		if scope == last {
			continue
		}
		last = scope
		records, err := newGkmClientRecords(scoped.networkId, nil, scoped.instance.secrets(scoped.networkId, gkmMigrationSecretsNamespace(scope)))
		if err != nil {
			return err
		}
		named, err := records.log(repoId)
		if err != nil {
			return err
		}
		if named != nil && !gkmLogAmong(logs, named) {
			continue
		}
		if err := records.forget(repoId, logs); err != nil {
			return err
		}
	}
	return nil
}

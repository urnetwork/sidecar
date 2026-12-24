// Migration evidence and replay files use the same authenticated network scope as the keychain.
package sidecar

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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

// Never reuse a proof or draft after a shred interrupted its removal.
func (self gkmClientRecords) checkForgotten(repoId Id) error {
	if self.files == nil {
		return nil
	}
	raw, err := self.read(gkmForgottenRecordName(repoId), 1)
	if errors.Is(err, ErrGkmKeyMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(raw) != 1 || raw[0] != gkmRecordVersion {
		return fmt.Errorf("%w: a GKM shred marker", ErrGkmMalformed)
	}
	return ErrGkmKeyMissing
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

// Erases a repo's evidence before its keychain pins disappear. A native keychain removes every
// record in one swap. A legacy adapter retains the original pins-last order.
func (self gkmClientRecords) forget(repoId Id) error {
	defer lockGkmRepoRecords(repoId)()
	prefix := gkmRepoRecordName(repoId, "")
	if self.files != nil {
		if err := self.write(gkmForgottenRecordName(repoId), []byte{gkmRecordVersion}); err != nil {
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
// marker of its own, so a move still running puts nothing back. Only the network's own client does, not a move's.
func (self gkmClientRecords) forgetMoved(repoId Id) error {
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
		if err := records.forget(repoId); err != nil {
			return err
		}
	}
	return nil
}

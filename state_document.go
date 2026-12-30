// A large document kept as one whole file and, beside it, the changes since, so a small change to it writes that change
// alone (DESIGN-COMPUTE §53.2): the EVS pins and read records, and the budget ledger.
//
//	<name>              the whole, as it would be without any change
//	<name>.<20 digits>  one change: the SHA-256 of the whole it was made on, 32 B, then the change in the writer's form
//
// A reader takes the whole, then its changes in their order. Once the changes pass the whole in size, or are many, the
// next one writes the whole again and removes them, all in one batch.
//
// A change made on another whole than the one there is passed over. An older version knows no changes and writes the
// whole without them, and what it wrote then is the document. So a change never moves a whole it was not made on.
//
// Only a store that keeps a batch whole has changes, since there a file more costs no sync of its own. Any other store
// has the whole written each time, but for a document whose owner takes changes in memory too: where the files end with
// the process nothing costs a sync, and the whole each time costs more the longer it gets.
//
// An older version would read the whole and miss the changes, and miss what a network's log still holds. So sidecar.json
// is at a version it refuses while there may be any, and an orderly close writes every whole, cuts the logs, and puts
// the version back (noteLogged, forgetLoggedWithLock).

package sidecar

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
)

// The digits of a change's number.
const storeDocumentNumberDigitCount = 20

// One document's files. A change answers the next and leaves this one as it was, so a writer installs it only with what
// the change made.
type storeDocument struct {
	name string
	// has changes in a store that is in memory alone too
	inMemory bool
	// the whole there is, false for none
	hasWhole       bool
	wholeSha256    [sha256.Size]byte
	wholeByteCount int64
	// every change's file there is, those passed over among them, and what the others hold
	changeNames     []string
	changeByteCount int64
	nextNumber      uint64
}

var (
	errStoreNotOpened   = errors.New("the network was not open")
	errStoreHasChanges  = errors.New("a document still has changes")
	errStoreHasSegments = errors.New("the log still has segments")
)

// Whether name is a change's of the document named document.
func isStoreDocumentChange(document string, name string) bool {
	digits, ok := strings.CutPrefix(name, document+".")
	return ok && len(digits) == storeDocumentNumberDigitCount && strings.Trim(digits, "0123456789") == ""
}

// Reads the document name of store: read is given the whole, if there is one, then each change made on it, in order,
// and keeps no part of them. names is what the store holds at name's directory, and maxByteCount bounds each file, 0
// for no bound.
func openStoreDocument(store SidecarStore, name string, names []string, maxByteCount int64,
	read func(content []byte, isChange bool) error) (*storeDocument, error) {
	document := &storeDocument{name: name}
	for _, held := range names {
		if isStoreDocumentChange(name, held) {
			document.changeNames = append(document.changeNames, held)
		}
	}
	slices.Sort(document.changeNames)
	if count := len(document.changeNames); count != 0 {
		last := document.changeNames[count-1]
		if _, err := fmt.Sscanf(last[len(last)-storeDocumentNumberDigitCount:], "%d", &document.nextNumber); err != nil {
			return nil, fmt.Errorf("%w: a document's change", ErrSidecarStoreFailed)
		}
		document.nextNumber += 1
	}
	whole, err := readStoreDocumentFile(store, name, maxByteCount)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return document, nil
	}
	if err != nil {
		return nil, err
	}
	document.hasWhole, document.wholeSha256, document.wholeByteCount = true, sha256.Sum256(whole), int64(len(whole))
	if err := read(whole, false); err != nil {
		return nil, err
	}
	for _, changeName := range document.changeNames {
		change, err := readStoreDocumentFile(store, changeName, maxByteCount)
		if err != nil {
			return nil, err
		}
		if len(change) < sha256.Size {
			return nil, fmt.Errorf("%w: a document's change", ErrSidecarStoreFailed)
		}
		if !bytes.Equal(change[:sha256.Size], document.wholeSha256[:]) {
			continue
		}
		if err := read(change[sha256.Size:], true); err != nil {
			return nil, err
		}
		document.changeByteCount += int64(len(change))
	}
	return document, nil
}

// A file of a document's, whole within its bound.
func readStoreDocumentFile(store SidecarStore, name string, maxByteCount int64) ([]byte, error) {
	reader, err := store.Open(name)
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	if maxByteCount == 0 {
		return io.ReadAll(reader)
	}
	content, err := io.ReadAll(io.LimitReader(reader, maxByteCount+1))
	if err == nil && maxByteCount < int64(len(content)) {
		err = fmt.Errorf("%w: a document past its bound", ErrSidecarStoreFailed)
	}
	return content, err
}

// Puts a change in batch, or the document whole, which whole answers with the change made, where it is time for that.
func (self *storeDocument) put(batch *SidecarStoreBatch, store SidecarStore, change []byte, whole func() ([]byte, error)) (*storeDocument, error) {
	if self.takesChange(store, int64(len(change))) {
		return self.putChange(batch, store, change), nil
	}
	content, err := whole()
	if err != nil {
		return nil, err
	}
	return self.putWhole(batch, store, content), nil
}

// Whether a change of byteCount goes beside the whole.
func (self *storeDocument) takesChange(store SidecarStore, byteCount int64) bool {
	if !self.hasWhole || !SidecarStoreIsAtomic(store) && !(self.inMemory && sidecarStoreEndsWithProcess(store)) {
		return false
	}
	settings := store.(*sealedStore).instance.settings
	return len(self.changeNames) < settings.DocumentChangeCount &&
		self.changeByteCount+byteCount <= max(self.wholeByteCount, settings.DocumentChangeByteCount)
}

// Whether store is in memory alone, as an ephemeral sidecar's is: no kill leaves a part of a batch there, since it leaves
// nothing.
func sidecarStoreEndsWithProcess(store SidecarStore) bool {
	sealed, ok := store.(*sealedStore)
	if !ok {
		return false
	}
	_, ok = sealed.instance.backend.(*memoryStoreBackend)
	return ok
}

// Puts a change.
func (self *storeDocument) putChange(batch *SidecarStoreBatch, store SidecarStore, change []byte) *storeDocument {
	next := *self
	name := fmt.Sprintf("%s.%0*d", self.name, storeDocumentNumberDigitCount, self.nextNumber)
	content := make([]byte, 0, sha256.Size+len(change))
	content = append(append(content, self.wholeSha256[:]...), change...)
	batch.Put(store, name, content)
	clear(content)
	next.changeNames = append(slices.Clip(self.changeNames), name)
	next.changeByteCount += int64(sha256.Size + len(change))
	next.nextNumber += 1
	return &next
}

// Puts the whole and removes every change.
func (self *storeDocument) putWhole(batch *SidecarStoreBatch, store SidecarStore, whole []byte) *storeDocument {
	batch.Put(store, self.name, whole)
	for _, name := range self.changeNames {
		batch.Remove(store, name)
	}
	return &storeDocument{name: self.name, inMemory: self.inMemory, hasWhole: true, wholeSha256: sha256.Sum256(whole),
		wholeByteCount: int64(len(whole)), nextNumber: self.nextNumber}
}

// Removes the document's every file.
func (self *storeDocument) remove(batch *SidecarStoreBatch, store SidecarStore) {
	batch.Remove(store, self.name)
	for _, name := range self.changeNames {
		batch.Remove(store, name)
	}
}

// Whether the document has changes an older version would miss.
func (self *storeDocument) hasChanges() bool {
	return self != nil && len(self.changeNames) != 0
}

// One document a close writes whole.
type storeDocumentFold struct {
	networkId Id
	path      string
}

// Keeps fold, which writes the document whole, for the close of store's instance while the document has changes. The
// instance holds what the document's owner holds until then.
func keepStoreDocumentFold(store SidecarStore, document *storeDocument, fold func() error) {
	sealed, ok := store.(*sealedStore)
	if !ok || sealed.networkId == nil {
		return
	}
	path, err := sealed.networkPath(document.name)
	if err != nil {
		return
	}
	key := storeDocumentFold{networkId: *sealed.networkId, path: path}
	sealed.instance.stateLock.Lock()
	defer sealed.instance.stateLock.Unlock()
	if document.hasChanges() {
		sealed.instance.documentFolds[key] = fold
	} else {
		delete(sealed.instance.documentFolds, key)
	}
}

// Records durably, before a network's first append, that its files may be behind its log, and so its documents their
// changes. The caller holds none of the log's locks.
func (self *SidecarInstance) noteLogged(networkId Id) error {
	if document := self.currentDocument(); document != nil && slices.Contains(document.LoggedNetworkIds, networkId) {
		return nil
	}
	self.operationLock.Lock()
	defer self.operationLock.Unlock()
	if document := self.currentDocument(); document != nil && slices.Contains(document.LoggedNetworkIds, networkId) {
		return nil
	}
	return self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.setLogged(append(slices.Clone(document.LoggedNetworkIds), networkId))
		return nil
	})
}

// Writes every document of the networks that ends names whole where it has changes, so their close leaves none.
func (self *SidecarInstance) foldDocuments(ends func(networkId Id) bool) {
	folds := map[storeDocumentFold]func() error{}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		maps.DeleteFunc(self.documentFolds, func(key storeDocumentFold, fold func() error) bool {
			if !ends(key.networkId) {
				return false
			}
			folds[key] = fold
			return true
		})
	}()
	for _, fold := range folds {
		if err := fold(); err != nil {
			self.log.Infof("[keys]a document keeps its changes: %s", err)
		}
	}
}

// Takes back noteLogged's record of each network whose files are now what an older version reads whole: one closed here
// that kept no segment and no change, and one that is gone. Any other keeps its record, so an older version refuses the
// state until this one has opened and closed it.
func (self *SidecarInstance) forgetLoggedWithLock(closedNetworkIds []Id) {
	document := self.currentDocument()
	if document == nil || len(document.LoggedNetworkIds) == 0 {
		return
	}
	remaining := slices.DeleteFunc(slices.Clone(document.LoggedNetworkIds), func(networkId Id) bool {
		err := self.checkSettled(networkId, slices.Contains(closedNetworkIds, networkId))
		if err != nil {
			self.log.Infof("[keys]a network's log stays for the next start: %s", err)
		}
		return err == nil
	})
	if len(remaining) == len(document.LoggedNetworkIds) {
		return
	}
	if err := self.editDocumentWithLock(func(document *sidecarStateDocument) error {
		document.setLogged(remaining)
		return nil
	}); err != nil {
		self.log.Warningf("[keys]sidecar.json keeps the record of a log that is gone: %s", err)
	}
}

// Nil where a network holds nothing an older version would miss.
func (self *SidecarInstance) checkSettled(networkId Id, wasOpen bool) error {
	prefix := networkFilePath(networkId, "")
	entries, err := self.backend.List(prefix)
	if err != nil {
		return err
	}
	if len(entries) != 0 && !wasOpen {
		return errStoreNotOpened
	}
	for _, entry := range entries {
		path := strings.TrimPrefix(entry.Name, prefix)
		if isNetworkLogPath(path) {
			return errStoreHasSegments
		}
		if index := strings.LastIndex(path, "."); 0 <= index && isStoreDocumentChange(path[:index], path) {
			return errStoreHasChanges
		}
	}
	return nil
}

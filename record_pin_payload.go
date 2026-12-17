//go:build !js && !ios_extension && !sidecar_http

package sidecar

import (
	"io"
	"sync"
)

// Private, before the first refresh or any alias. The caller holds
// host.records.stateLock and must install the returned session with
// this same reader, or close it after unlocking. Directory only narrows
// a sealed store. No storage, authority or listener call during binding.
func (self *recordPayloadGeneration) newPinSessionWithLock(host *Sidecar, enrollment *Id) (recordPinSession, error) {
	if enrollment == nil || host.recordEnrollment() != enrollment {
		return nil, ErrSidecarClosed
	}
	if host.records.record != nil || host.records.pinSession != nil || self.retired || self.refreshing ||
		self.refs != 1 || self.archive == nil || self.archive.pending || self.published || self.pinHost != nil {
		return nil, errRecordPayloadMode
	}
	reader := self.reader
	log := reader.logs[self.logId]
	store, ok := reader.store.(*sealedStore)
	identity := host.Identity()
	if !ok || !recordPinsOnDisk(store) || store.instance != host.instance || store.networkId == nil ||
		*store.networkId != *enrollment || store.directory != recordComponentName || store.class != recordComponentName ||
		identity == nil || identity.NetworkId != *enrollment || identity.SidecarId != reader.sidecarId ||
		reader.chain.store != store || reader.forVaultMerge || reader.pinSession != nil || reader.fetchEveryBody != nil ||
		len(reader.syncHooks) != 0 || reader.ordinarySync != nil || len(reader.logs) != 1 ||
		log == nil || !log.payloadReserved || log.pins != nil {
		return nil, errRecordPayloadMode
	}
	session, ok := newRecordPinSession(host, *enrollment, store).(*recordPinHost)
	if !ok {
		return nil, errRecordPayloadMode
	}
	if err := session.scratch.problem(); err != nil {
		return nil, err
	}
	parent := session.scratch.SidecarStore.(*sealedStore)
	dir, err := parent.Directory(self.name, "")
	if err != nil {
		return nil, err
	}
	session.enrollment, session.payload = enrollment, self
	self.parent = parent
	self.store = &recordPinChunks{store: dir, session: session}
	self.pinHost, reader.pinSession = session, session
	return session, nil
}

// Only Blob uses this store. writeChunk and blobChunkCache.read defer
// the file close in the same local call. A BlobReader may cache a chunk
// across a visitor but never carries an open file or an admission.
type recordPinChunks struct {
	store   SidecarStore
	session *recordPinHost
}

// A chunk opened for reading, whose close also leaves the pin session.
type recordPinChunkReader struct {
	io.ReadCloser
	closeFile func() error
}

// Closes the file and leaves the session, once.
func (self *recordPinChunkReader) Close() error { return self.closeFile() }

// A chunk created for writing, whose close also leaves the pin session.
type recordPinChunkWriter struct {
	SidecarStoreWriter
	closeFile func() error
}

// Closes the file and leaves the session, once.
func (self *recordPinChunkWriter) Close() error { return self.closeFile() }

// A close of file that runs once and then leaves the session.
func (self *recordPinChunks) closeFile(file io.Closer) func() error {
	return sync.OnceValue(func() error {
		defer self.session.leave()
		return file.Close()
	})
}

// Opens name inside the pin session, which the reader holds until it closes.
func (self *recordPinChunks) Open(name string) (io.ReadCloser, error) {
	if err := self.session.enter(); err != nil {
		return nil, err
	}
	in, err := self.store.Open(name)
	if err != nil {
		self.session.leave()
		return nil, err
	}
	return &recordPinChunkReader{ReadCloser: in, closeFile: self.closeFile(in)}, nil
}

// Creates name inside the pin session, which the writer holds until it closes.
func (self *recordPinChunks) Create(name string) (SidecarStoreWriter, error) {
	if err := self.session.enter(); err != nil {
		return nil, err
	}
	out, err := self.store.Create(name)
	if err != nil {
		self.session.leave()
		return nil, err
	}
	return &recordPinChunkWriter{SidecarStoreWriter: out, closeFile: self.closeFile(out)}, nil
}

// After detachment, the session sweeps this entire subtree once the
// last local file is closed. Late releases must never touch a new store.
func (self *recordPinChunks) Remove(name string) error {
	if self.session.enter() != nil {
		return nil
	}
	defer self.session.leave()
	return self.store.Remove(name)
}

// Lists prefix inside the pin session.
func (self *recordPinChunks) List(prefix string) ([]SidecarStoreEntry, error) {
	if err := self.session.enter(); err != nil {
		return nil, err
	}
	defer self.session.leave()
	return self.store.List(prefix)
}

// The store's directory name of class, in the same pin session.
func (self *recordPinChunks) Directory(name, class string) (SidecarStore, error) {
	dir, err := self.store.Directory(name, class)
	if err != nil {
		return nil, err
	}
	return &recordPinChunks{store: dir, session: self.session}, nil
}

// The session can finish its sweep before a retiring visitor returns.
// Only a still-admitted owner may do an earlier subtree removal itself.
func (self *recordPayloadGeneration) removeScratch() error {
	if self.pinHost != nil {
		if self.pinHost.enter() != nil {
			return nil
		}
		defer self.pinHost.leave()
	}
	_, err := self.parent.removeDirectory(self.name)
	return err
}

//go:build !sidecar_http && !ios_extension

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Reads a sealed projection page after the supplied log position.
type storageJoinProjectionReader func(context.Context, uint64) (*ConfigProjectionBlobPage, error)

// Verify into a private log. A refused page, canceled read or wrong final pin
// discards the entire candidate, including any pages already applied. gives says of the verified state whether the
// listed holder serves the store until this device, which the log names, takes it over; nil for a reader that takes none.
// The answer knows of each of pins whether the log has it, however long ago (storageJoinVerified.holds).
func storageJoinVerify(ctx context.Context, settings *ConfigLogSettings, networkId Id, entry *SocketListenerInfo, store SidecarStore,
	read storageJoinProjectionReader, gives func(state *ConfigState, holderId Id) bool, device *SidecarStorageDeviceSettings, pins []*bridge.AuthPin) (*storageJoinVerified, error) {
	verifier := &storageJoinVerifier{
		settings: settings, networkId: networkId, entry: entry, gives: gives, spoolStore: store, spoolLimit: device.JoinReadPageByteCount, pins: pins,
	}
	defer func() { verifier.prefix.abort() }()
	for pageIndex := 0; pageIndex < device.JoinReadPageCount; pageIndex++ {
		page, err := read(ctx, verifier.after)
		if err != nil {
			return nil, err
		}
		if page == nil {
			return nil, storageJoinRefused("the log answered no page")
		}
		verified, err := verifier.verifyPage(ctx, page)
		closeErr := page.Close()
		if err != nil || closeErr != nil {
			return nil, errors.Join(err, closeErr)
		}
		if verified != nil {
			return verified, nil
		}
	}
	return nil, storageJoinRefused("the log is longer than a join reads")
}

// The private replay state carried across pages of one candidate's log.
type storageJoinVerifier struct {
	settings   *ConfigLogSettings
	networkId  Id
	entry      *SocketListenerInfo
	gives      func(state *ConfigState, holderId Id) bool
	spoolStore SidecarStore
	spoolLimit int64
	pins       []*bridge.AuthPin

	log     *ConfigLog
	after   uint64
	started bool
	prefix  *storageJoinRetainedPrefix
	// those of pins that the log had as it was read past them
	passed []*bridge.AuthPin
}

// Advances the private log and returns the verified candidate only on the final page.
func (self *storageJoinVerifier) verifyPage(ctx context.Context, page *ConfigProjectionBlobPage) (*storageJoinVerified, error) {
	if err := self.verifyGenesis(page); err != nil {
		return nil, err
	}
	if page.EntryCount() == 0 {
		if page.More {
			return nil, storageJoinRefused("the log answered an empty page with more to come")
		}
		return nil, storageJoinRefused("the store's log holds no base")
	}

	source := storageJoinRowsSource{page: page}
	newestBaseHasRows := false
	for i := range page.EntryCount() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		body, err := page.Entry(i)
		if err != nil {
			return nil, err
		}
		entry, err := readStorageJoinEntry(body)
		if err != nil {
			return nil, storageJoinRefused("the store's log does not parse")
		}
		if len(entry.GetPrevChain()) != sha256.Size || !bytes.Equal(entry.GetNetworkId(), self.networkId.Bytes()) {
			return nil, storageJoinRefused("the store's log did not verify")
		}
		n := entry.GetN()
		if n == 0 || (self.after != 0 && n != self.after+1) {
			return nil, storageJoinRefused("the log's pages do not run forward")
		}
		if self.after == 0 && n == 1 {
			self.started = true
		}
		if self.started {
			if err := entry.loadBody(); err != nil {
				return nil, err
			}
			if _, err := self.log.applyEntry(entry.AuthEntry, nil, source); err != nil {
				return nil, storageJoinRefused("the store's log did not verify")
			}
			for _, pin := range self.pins {
				if pin.GetVersion() == n && equalConfigAdoptionPin(pin, self.log.State().Pin()) {
					self.passed = append(self.passed, pin)
				}
			}
		} else {
			if self.prefix == nil {
				self.prefix = newStorageJoinRetainedPrefix(self.spoolStore, self.spoolLimit)
			}
			if err := self.prefix.append(body); err != nil {
				return nil, err
			}
			// A retained start uses the newest base of the page and its exact rows, as it finds them: only the
			// bases after it have rows to be compared with (checkBaseLogPart).
			if entry.GetKind() == bridge.AuthEntryKindBase {
				if err := entry.loadBody(); err != nil {
					return nil, err
				}
				_, header, err := configParseBase(entry.AuthEntry)
				newestBaseHasRows = false
				if err == nil && len(header.GetRowsSha256()) == sha256.Size {
					_, err := page.OpenRows([sha256.Size]byte(header.GetRowsSha256()))
					newestBaseHasRows = err == nil
				}
			}
		}
		self.after = n
	}
	if !self.started && newestBaseHasRows {
		if err := self.prefix.restore(ctx, self.log, source); err != nil {
			return nil, storageJoinRefused("the store's log did not verify")
		}
		self.prefix = nil
		self.started = true
	}
	if page.More {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	state := self.log.State()
	if !self.started || state.Base() == nil {
		return nil, storageJoinRefused("the store's log holds no base")
	}
	if !proto.Equal(page.Tip, state.Pin()) {
		return nil, storageJoinRefused("the store's log does not reach its reported tip")
	}
	indexer, ok := state.StoreIndexer()
	// marked island: the store an export brought back to this device, the one island a join's reader is ever given; and
	// the hosted log, which api holds
	unheld := self.entry.AppMode == SocketStoreAppModeIsland || self.entry.AppMode == storageJoinAppModeHosted
	if !unheld && (!ok || indexer.SidecarId != self.entry.SidecarId && (self.gives == nil || !self.gives(state, self.entry.SidecarId))) {
		return nil, storageJoinRefused("the store's log designates another store indexer, or none")
	}
	if len(self.entry.IdentityPublicKey) != 0 && !state.IdentityKeyMatches(self.entry.SidecarId, self.entry.IdentityPublicKey) {
		return nil, storageJoinRefused("the store's log admits its holder under another identity key")
	}
	return &storageJoinVerified{genesis: state.Genesis(), genesisSha256: state.genesisChain, state: state, log: self.log, passed: self.passed}, nil
}

// Checks the first page's signed Genesis against the listing and any later copy against the same digest.
func (self *storageJoinVerifier) verifyGenesis(page *ConfigProjectionBlobPage) error {
	genesis, err := page.Genesis()
	if err != nil {
		return err
	}
	if genesis == nil {
		if self.log == nil {
			return storageJoinRefused("the log carries no Signed Genesis")
		}
		return nil
	}
	digest, err := storageConfigGenesisDigest(genesis)
	if err != nil {
		return err
	}
	if self.log != nil {
		if digest != self.log.State().genesisChain {
			return storageJoinRefused("the store's pages changed Signed Genesis")
		}
		return nil
	}
	if !bytes.Equal(digest[:], self.entry.StoreGenesis) {
		return storageJoinRefused("the store's Signed Genesis does not match its listing")
	}
	signedGenesis, err := readStorageJoinSignedGenesis(genesis)
	if err != nil {
		return storageJoinRefused("the store's Genesis does not verify")
	}
	verified, err := configVerifyGenesis(signedGenesis)
	if err != nil {
		return storageJoinRefused("the store's Genesis does not verify")
	}
	log := newConfigLog(self.settings, verified, digest, nil)
	if log.networkId != self.networkId {
		return storageJoinRefused("the store's Genesis names another network")
	}
	log.rowsOnly = true
	log.indexedReplay = true
	self.log = log
	return nil
}

// The current page's indexed rows for the private join verifier.
type storageJoinRowsSource struct {
	ConfigNoRowsSource
	page *ConfigProjectionBlobPage
}

// Opens the matching rows in the current sealed page.
func (self storageJoinRowsSource) indexedProjection(digest [sha256.Size]byte) (BlobSource, error) {
	return self.page.OpenRows(digest)
}

// The pre-base run survives multiple responses in sealed scratch. Its count and
// byte limit are the same as before, but those entries need not occupy the heap
// while a holder supplies more pages.
type storageJoinRetainedPrefix struct {
	body  *BlobWriter
	index *BlobWriter
	limit int64
	bytes int64
	count int
}

// Starts a bounded entry spool and a separate offset index in scratch storage.
func newStorageJoinRetainedPrefix(store SidecarStore, maxBytes int64) *storageJoinRetainedPrefix {
	budget := NewBlobBudget(0)
	return &storageJoinRetainedPrefix{body: NewBlobWriter(store, budget), index: NewBlobWriter(store, budget), limit: maxBytes}
}

const storageJoinRetainedIndexByteCount = 16

// Stores one retained entry and indexes its offset and length within the prefix budget.
func (self *storageJoinRetainedPrefix) append(entry BlobSource) error {
	size := entry.Size()
	if self.limit-self.bytes < size {
		return storageJoinRefused("the retained log starts too far before its usable base")
	}
	reader := NewBlobReader(entry)
	defer reader.Close()
	if written, err := io.Copy(self.body, reader); err != nil {
		return err
	} else if written != size {
		return io.ErrUnexpectedEOF
	}
	var record [storageJoinRetainedIndexByteCount]byte
	binary.BigEndian.PutUint64(record[:8], uint64(self.bytes))
	binary.BigEndian.PutUint64(record[8:], uint64(size))
	if _, err := self.index.Write(record[:]); err != nil {
		return err
	}
	self.bytes += size
	self.count++
	return nil
}

// Discards both unfinished streams of a retained prefix.
func (self *storageJoinRetainedPrefix) abort() {
	if self != nil {
		self.body.Abort()
		self.index.Abort()
	}
}

// Seals both streams and replays the retained prefix one indexed entry at a time.
func (self *storageJoinRetainedPrefix) restore(ctx context.Context, log *ConfigLog, source ConfigRowsSource) (restoreErr error) {
	body, err := self.body.Blob()
	if err != nil {
		return err
	}
	defer func() { restoreErr = errors.Join(restoreErr, body.Close()) }()
	index, err := self.index.Blob()
	if err != nil {
		return err
	}
	defer func() { restoreErr = errors.Join(restoreErr, index.Close()) }()
	indexReader, bodyReader := index.Reader(), body.Reader()
	defer indexReader.Close()
	defer bodyReader.Close()
	read := func(i int) (*bridge.AuthEntry, []byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		var record [storageJoinRetainedIndexByteCount]byte
		if err := recordReadFull(indexReader, record[:], int64(i)*storageJoinRetainedIndexByteCount); err != nil {
			return nil, nil, err
		}
		offset, size := int64(binary.BigEndian.Uint64(record[:8])), int64(binary.BigEndian.Uint64(record[8:]))
		if offset < 0 || size < 0 || self.bytes < offset || self.bytes-offset < size {
			return nil, nil, io.ErrUnexpectedEOF
		}
		entry, err := readStorageJoinEntry(BlobSection(bodyReader, offset, size))
		if err != nil {
			return nil, nil, err
		}
		if err := entry.loadBody(); err != nil {
			return nil, nil, err
		}
		return entry.AuthEntry, nil, nil
	}
	return log.restoreEntries(self.count, read, configRetainedRowsSource{next: source}, nil)
}

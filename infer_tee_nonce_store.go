//go:build !ios_extension && !sidecar_http

// The device's durable record of the provider's one-use nonces it has sealed a request under (DESIGN-COMPUTE §6.6's
// steps 2 and 5, §5.6; TEE-LAUNCH-M12B's teep-m12b-beacon-nonces: durable one-use consumption across restart). The
// TEE path spends an instance's nonce here at the send, after its last checks and before anything is sealed under it,
// so no retry, no second caller and no restart of the daemon seals a second request under a nonce that prepare handed
// out once. A nonce spent already refuses the send, whatever prepare claims of it.
//
//	record  per nonce, SHA-256("urnetwork-sidecar-v1/infer-tee-nonce" ‖ provider ‖ instance id ‖ nonce), each part
//	        length-prefixed, and the deadline of the call that spent it (the first of the device's challenge, the
//	        signed policy, the passes and profiles, the beacon round and prepare's nonce lifetime): the device seals
//	        under no nonce past that deadline, so a record goes once it passes
//	file    infer-tee/nonces in the network's sealed store (SidecarStore: authenticated, swapped in whole at Commit,
//	        durable once Commit returns): its format's version, then the records, rewritten whole at each spend
//	bound   at most InferTeeSettings.NonceRecordMaxCount records at once; a spend past it, with none lapsed, ends
//	        capacity until one lapses
//
// A file that does not read refuses every spend (fail closed): nothing here can tell which nonces it held. The broker
// keeps its own one-use record (§6.6), which this does not replace: a nonce replayed to the provider after its record
// lapsed is the provider's and the broker's to refuse.
//
// Safe for concurrent use: each spend reads, checks and rewrites the file under stateLock.

package sidecar

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// The record's directory and seal class in the network's store, and its file.
const (
	inferTeeNonceStoreDirectory = "infer-tee"
	inferTeeNonceStoreClass     = "infer-tee"
	inferTeeNonceStoreFileName  = "nonces"
)

// The record file's format version: an identifier.
const inferTeeNonceStoreVersion uint16 = 1

// The domain label of a record's digest: an identifier of the format.
const inferTeeNonceDigestLabel = "urnetwork-sidecar-v1/infer-tee-nonce"

// The sizes the format fixes: its header (version and count) and one record (digest and deadline).
const (
	inferTeeNonceStoreHeaderByteCount = 2 + 4
	inferTeeNonceStoreRecordByteCount = sha256.Size + 8
)

// What a spend refuses with, besides a store's own failures.
var (
	// The nonce was spent already on this device.
	errInferTeeNonceSpent = errors.New("the provider's one-use nonce was already spent on this device")
	// The record holds its bound of nonces, none of them lapsed.
	errInferTeeNonceRecordFull = errors.New("the device's nonce record is full")
	// The record's file does not read as the format.
	errInferTeeNonceRecordFormat = errors.New("the device's nonce record does not read")
)

// One nonce the path is about to seal under.
type inferTeeNonceUse struct {
	// The provider, as the signed policy's line names it, and its instance prepare gave the nonce for.
	Provider   string
	InstanceId string
	// The provider's one-use nonce, as prepare gave it.
	Nonce string
	// The call's deadline (the file header's record).
	Expires time.Time
}

// The record's key for use: its digest (the file header).
func (self *inferTeeNonceUse) digest() [sha256.Size]byte {
	hash := sha256.New()
	hash.Write([]byte(inferTeeNonceDigestLabel))
	for _, part := range []string{self.Provider, self.InstanceId, self.Nonce} {
		hash.Write(binary.BigEndian.AppendUint32(nil, uint32(len(part))))
		hash.Write([]byte(part))
	}
	var digest [sha256.Size]byte
	hash.Sum(digest[:0])
	return digest
}

// Where the path spends each provider nonce before it seals under it. Implementations are safe for concurrent use.
type inferTeeNonceConsumer interface {
	// Spends use's nonce at now, durably: nil once the spend is committed, else the send's refusal, classed for the
	// support log.
	Consume(use *inferTeeNonceUse, now time.Time) error
}

// What newInferTeeNonceStore builds on.
type inferTeeNonceStoreArgs struct {
	// Nil reads DefaultInferTeeSettings.
	Settings *InferTeeSettings
	// Required: the store the record lives in, looked up at each spend, so a network enrolled after the path was
	// built is found.
	Store func() (SidecarStore, error)
}

// See the file header.
type inferTeeNonceStore struct {
	settings *InferTeeSettings
	store    func() (SidecarStore, error)

	stateLock sync.Mutex
}

var _ inferTeeNonceConsumer = (*inferTeeNonceStore)(nil)

// A record over args.
func newInferTeeNonceStore(args *inferTeeNonceStoreArgs) (*inferTeeNonceStore, error) {
	if args == nil || args.Store == nil {
		return nil, errors.New("TEE nonce record: a store")
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultInferTeeSettings()
	}
	return &inferTeeNonceStore{settings: settings, store: args.Store}, nil
}

// The record in sidecar's network store, which it looks up at each spend: before the Sidecar enrolls, every spend
// refuses.
func newSidecarInferTeeNonceStore(sidecar *Sidecar, settings *InferSettings) inferTeeNonceConsumer {
	teeSettings := DefaultInferTeeSettings()
	if settings != nil && settings.Tee != nil {
		teeSettings = settings.Tee
	}
	return &inferTeeNonceStore{
		settings: teeSettings,
		store: func() (SidecarStore, error) {
			return sidecar.LocalStore().Directory(inferTeeNonceStoreDirectory, inferTeeNonceStoreClass)
		},
	}
}

// One record: a nonce's digest and its call's deadline in Unix milliseconds.
type inferTeeNonceRecord struct {
	digest    [sha256.Size]byte
	expiresMs int64
}

// See inferTeeNonceConsumer.
func (self *inferTeeNonceStore) Consume(use *inferTeeNonceUse, now time.Time) error {
	if use == nil || use.Provider == "" || use.InstanceId == "" || use.Nonce == "" || use.Expires.IsZero() {
		return inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "the send names no nonce to spend"))
	}
	if !clockBeforeEnd(now, use.Expires) {
		return inferTeeRefuse(SupportLogTeeRefusalExpired, newInferError(InferErrorTeeUnverified, "the TEE selection expired before sealing"))
	}
	testHookBarrier("infer.tee_nonce.consume.before", "")
	err := self.consume(use, now)
	testHookBarrier("infer.tee_nonce.consume.after", "")
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errInferTeeNonceSpent):
		return inferTeeRefuse(SupportLogTeeRefusalPrepare, newInferError(InferErrorTeeUnverified, "%s", err))
	case errors.Is(err, errInferTeeNonceRecordFull):
		refusal := newInferError(InferErrorCapacity, "%s", err)
		refusal.RetryAtMs = self.nextLapse(now)
		return inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, refusal)
	default:
		return inferTeeRefuse(SupportLogTeeRefusalDeviceFailed, newInferError(InferErrorTeeUnverified, "the device could not record its one-use nonce: %s", err))
	}
}

// The spend itself, under stateLock: the file read, its lapsed records dropped, use's checked, and the file
// rewritten with it.
func (self *inferTeeNonceStore) consume(use *inferTeeNonceUse, now time.Time) error {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	store, err := self.store()
	if err != nil {
		return err
	}
	records, err := self.readWithLock(store)
	if err != nil {
		return err
	}
	records = inferTeeNonceCurrentRecords(records, now)
	digest := use.digest()
	for _, record := range records {
		if record.digest == digest {
			return errInferTeeNonceSpent
		}
	}
	if self.settings.NonceRecordMaxCount <= len(records) {
		return errInferTeeNonceRecordFull
	}
	records = append(records, inferTeeNonceRecord{digest: digest, expiresMs: use.Expires.UnixMilli()})
	return self.writeWithLock(store, records)
}

// When the record's first current entry lapses, in Unix milliseconds: capacity's retry time, 0 where it reads none.
func (self *inferTeeNonceStore) nextLapse(now time.Time) int64 {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	store, err := self.store()
	if err != nil {
		return 0
	}
	records, err := self.readWithLock(store)
	if err != nil {
		return 0
	}
	next := int64(0)
	for _, record := range inferTeeNonceCurrentRecords(records, now) {
		if next == 0 || record.expiresMs < next {
			next = record.expiresMs
		}
	}
	return next
}

// The records whose call's deadline has not passed at now.
func inferTeeNonceCurrentRecords(records []inferTeeNonceRecord, now time.Time) []inferTeeNonceRecord {
	nowMs := now.UnixMilli()
	current := records[:0]
	for _, record := range records {
		if nowMs < record.expiresMs {
			current = append(current, record)
		}
	}
	return current
}

// The records as kept, none where there is no file; an error where the file does not read as the format.
func (self *inferTeeNonceStore) readWithLock(store SidecarStore) ([]inferTeeNonceRecord, error) {
	reader, err := store.Open(inferTeeNonceStoreFileName)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	maxByteCount := inferTeeNonceStoreHeaderByteCount + max(self.settings.NonceRecordMaxCount, 0)*inferTeeNonceStoreRecordByteCount
	data, err := io.ReadAll(io.LimitReader(reader, int64(maxByteCount)+1))
	if err != nil {
		return nil, err
	}
	if len(data) < inferTeeNonceStoreHeaderByteCount || maxByteCount < len(data) ||
		binary.BigEndian.Uint16(data[0:2]) != inferTeeNonceStoreVersion {
		return nil, errInferTeeNonceRecordFormat
	}
	count := int(binary.BigEndian.Uint32(data[2:6]))
	body := data[inferTeeNonceStoreHeaderByteCount:]
	if len(body) != count*inferTeeNonceStoreRecordByteCount {
		return nil, fmt.Errorf("%w: %d bytes for %d records", errInferTeeNonceRecordFormat, len(body), count)
	}
	records := make([]inferTeeNonceRecord, count)
	for i := range records {
		at := body[i*inferTeeNonceStoreRecordByteCount:]
		copy(records[i].digest[:], at[:sha256.Size])
		records[i].expiresMs = int64(binary.BigEndian.Uint64(at[sha256.Size:inferTeeNonceStoreRecordByteCount]))
	}
	return records, nil
}

// Writes records whole; durable once it returns nil (SidecarStoreWriter.Commit).
func (self *inferTeeNonceStore) writeWithLock(store SidecarStore, records []inferTeeNonceRecord) error {
	data := make([]byte, 0, inferTeeNonceStoreHeaderByteCount+len(records)*inferTeeNonceStoreRecordByteCount)
	data = binary.BigEndian.AppendUint16(data, inferTeeNonceStoreVersion)
	data = binary.BigEndian.AppendUint32(data, uint32(len(records)))
	for _, record := range records {
		data = append(data, record.digest[:]...)
		data = binary.BigEndian.AppendUint64(data, uint64(record.expiresMs))
	}
	writer, err := store.Create(inferTeeNonceStoreFileName)
	if err != nil {
		return err
	}
	defer writer.Close()
	if _, err := writer.Write(data); err != nil {
		return err
	}
	return writer.Commit()
}

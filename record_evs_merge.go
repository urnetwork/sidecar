//go:build !ios_extension

// RecordMergeStreams over a network's EvsClient (§11.12's vault row, §11.13.1's boundary row; D-RECORD-16, D-EVS-82):
// a vault merge's refs beside the streams of record_evs.go, whose reads and pushes these are.
//
//	merge ref     the merge's driver deposits, ingests and closes, one device alone, so its merge ref is no ref of
//	              evs's: each deposit is a file of the binding's own sealed store, evs-merge/<repo>/<migration>/<n>,
//	              its head and then its batch as lent. It holds entries' keys, as the drop key's deposits do, and never
//	              leaves the device: another device lists no merge ref here and reads none. A deposit asks what evs
//	              would: the depositor's own ref (REF_MODE), its right to write the repo in the verified state (SCOPE),
//	              and an id of no standing deposit (PATH_CONFLICT). A CONSUME removes those of its deposits that
//	              stand, and is PATH_CONFLICT where none does
//	merge stream  the ingester's owned ref ur/<sidecar_id>/merge/<migration_id>, which evs lets only its sidecar write
//	              and only by creating paths, pushed and read as the ingester's own stream is. Readers find it among
//	              the repo's refs by the name its head seals for them, opened under the generation of the push that
//	              made the ref, once a ref
//	close         the stream's last push, of one body file, s/1, that holds the Signed EvsMoved, and of no entry: a
//	              merge stream holds no other body, the merge having joined each inline. The head a reader is told is
//	              the one before it, which the EvsMoved names, and ReadMerged ends there. A push that files something
//	              after it is no honest ingester's: the head is then the ref's own, which the EvsMoved does not name,
//	              so readers refuse the stream with an alarm (record_reader.go's merge row)
//	admin         evs asks a stream's push for rw alone, so the binding holds the close to the driver's standing as a
//	              repo admin in its verified state, as each reader holds the EvsMoved's signer
//	vouch         another repo admin's EvsMoved of a closed stream's boundary, held to the admin row as the close is:
//	              the one push, of the one body file s/1, of an owned ref of its signer's,
//	              ur/<sidecar_id>/merge-vouch/<migration_id>/<ingester's sidecar_id>. It is no ref of the stream's, which
//	              its ingester alone may push, and a reader that knows no vouches passes over the name
//
// On desktop and mobile legs. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The merge refs' own format values.
const (
	// a merge stream's ref name after its ingester's ur/<Id.String()>/, and before its migration's Id.String()
	recordMergeStreamRefNameRest = "merge/"
	// a vouch's ref name after its signer's ur/<Id.String()>/, and before the migration's and the ingester's Id.String()
	recordMergeVouchRefNameRest = "merge-vouch/"
	// the merge refs' directory in the binding's store
	recordEvsMergeDirectory = "evs-merge/"
	recordEvsMergeVersion   = 1
	// the counter of the one body file a merge stream's close files, and a vouch, its Signed EvsMoved
	recordMergeMovedCounter = 1
)

// An ingester's merge stream's ref name: ur/<sidecar_id>/merge/<migration_id>, both as Id.String().
func recordMergeStreamRefName(ingesterSidecarId Id, migrationId Id) []byte {
	return EvsOwnedRefName(ingesterSidecarId, recordMergeStreamRefNameRest+migrationId.String())
}

// The ingester and migration a merge stream's ref name says, false for any other name.
func recordMergeStreamOf(refName []byte) (ingesterSidecarId Id, migrationId Id, ok bool) {
	ingesterId, ok := EvsOwnedRefOwner(refName)
	if !ok {
		return Id{}, Id{}, false
	}
	rest, ok := strings.CutPrefix(string(refName), string(EvsOwnedRefName(ingesterId, recordMergeStreamRefNameRest)))
	if !ok {
		return Id{}, Id{}, false
	}
	id, err := ParseId(rest)
	if err != nil || id == (Id{}) || !bytes.Equal(recordMergeStreamRefName(ingesterId, id), refName) {
		return Id{}, Id{}, false
	}
	return ingesterId, id, true
}

// The ref name of signerSidecarId's vouch for an ingester's merge stream: ur/<sidecar_id>/merge-vouch/<migration_id>/
// <ingester's sidecar_id>, each as Id.String().
func recordMergeVouchRefName(signerSidecarId Id, migrationId Id, ingesterSidecarId Id) []byte {
	return EvsOwnedRefName(signerSidecarId, recordMergeVouchRefNameRest+migrationId.String()+"/"+ingesterSidecarId.String())
}

// The signer a vouch's ref name says, and the migration and ingester of the stream it vouches for; false for any other
// name.
func recordMergeVouchOf(refName []byte) (signerSidecarId Id, migrationId Id, ingesterSidecarId Id, ok bool) {
	signerId, ok := EvsOwnedRefOwner(refName)
	if !ok {
		return Id{}, Id{}, Id{}, false
	}
	rest, ok := strings.CutPrefix(string(refName), string(EvsOwnedRefName(signerId, recordMergeVouchRefNameRest)))
	if !ok {
		return Id{}, Id{}, Id{}, false
	}
	migration, ingester, _ := strings.Cut(rest, "/")
	migrationId, migrationErr := ParseId(migration)
	ingesterSidecarId, ingesterErr := ParseId(ingester)
	if migrationErr != nil || ingesterErr != nil || migrationId == (Id{}) || ingesterSidecarId == (Id{}) ||
		!bytes.Equal(recordMergeVouchRefName(signerId, migrationId, ingesterSidecarId), refName) {
		return Id{}, Id{}, Id{}, false
	}
	return signerId, migrationId, ingesterSidecarId, true
}

// A ref of a repo.
type recordEvsRef struct {
	repoId Id
	refId  Id
}

// What the binding keeps of a merge stream between calls.
type recordEvsMergeStream struct {
	// read open by its ingester here, whose pushes need not ask again
	open bool
	// the push that closed it and the head before that push, with the Signed EvsMoved it filed
	closeVersion uint64
	chain        []byte
	moved        []byte
}

// A repo's refs as a read of its streams listed them, and when.
type recordEvsListing struct {
	heads []*protocol.EvsHeadSummary
	at    time.Time
}

// One deposit of a merge ref as its file's head states it, before the batch.
type recordEvsMergeDeposit struct {
	Version     int    `json:"version"`
	PushId      Id     `json:"push_id"`
	DepositId   Id     `json:"deposit_id"`
	Digest      []byte `json:"digest"`
	AuthVersion uint64 `json:"auth_version"`
	AuthChain   []byte `json:"auth_chain"`
	TimeMs      int64  `json:"time_ms"`
}

// The head's length ahead of it.
const recordEvsMergeHeadLengthByteCount = 4

// A repo's merge refs in the store, or one migration's.
func recordEvsMergePrefix(repoId Id, migrationId *Id) string {
	prefix := recordEvsMergeDirectory + hex.EncodeToString(repoId[:]) + "/"
	if migrationId != nil {
		prefix += hex.EncodeToString(migrationId[:]) + "/"
	}
	return prefix
}

// One standing deposit's file and its version in the merge ref.
type recordEvsMergeFile struct {
	name    string
	version uint64
}

// The standing deposits of this device's merge ref of migrationId, in version order.
func (self *RecordEvsStreams) mergeFiles(repoId Id, migrationId Id) ([]*recordEvsMergeFile, error) {
	prefix := recordEvsMergePrefix(repoId, &migrationId)
	entries, err := self.store.List(prefix)
	if err != nil {
		return nil, err
	}
	files := make([]*recordEvsMergeFile, 0, len(entries))
	for _, entry := range entries {
		version, err := strconv.ParseUint(strings.TrimPrefix(entry.Name, prefix), 10, 64)
		if err != nil || version == 0 {
			return nil, fmt.Errorf("%w: a merge deposit of no version", ErrSidecarStoreFailed)
		}
		files = append(files, &recordEvsMergeFile{name: entry.Name, version: version})
	}
	slices.SortFunc(files, func(a *recordEvsMergeFile, b *recordEvsMergeFile) int {
		if a.version < b.version {
			return -1
		}
		return 1
	})
	return files, nil
}

// A merge deposit's file at name, read to the end of its head: the head, and the batch still to read, the caller's to
// close.
func (self *RecordEvsStreams) openMergeFile(name string) (*recordEvsMergeDeposit, io.ReadCloser, error) {
	reader, err := self.store.Open(name)
	if err != nil {
		return nil, nil, err
	}
	head, err := func() (*recordEvsMergeDeposit, error) {
		length := make([]byte, recordEvsMergeHeadLengthByteCount)
		if _, err := io.ReadFull(reader, length); err != nil {
			return nil, err
		}
		content, err := io.ReadAll(io.LimitReader(reader, int64(binary.BigEndian.Uint32(length))))
		if err != nil {
			return nil, err
		}
		head := &recordEvsMergeDeposit{}
		if err := json.Unmarshal(content, head); err != nil || head.Version != recordEvsMergeVersion {
			return nil, fmt.Errorf("%w: a merge deposit's head", ErrSidecarStoreFailed)
		}
		return head, nil
	}()
	if err != nil {
		reader.Close()
		return nil, nil, err
	}
	return head, reader, nil
}

// Keeps one deposit in this device's merge ref of migrationId: see the file header's merge ref row.
func (self *RecordEvsStreams) MergeDeposit(ctx context.Context, repoId Id, migrationId Id, deposit *RecordStreamDeposit) (*RecordStreamCommit, error) {
	if migrationId == (Id{}) || deposit == nil || deposit.AuthPin == nil || deposit.DepositId == (Id{}) || deposit.Batch == nil {
		return nil, fmt.Errorf("%w: a merge deposit of no migration, id, pin or batch", ErrRecordDraftInvalid)
	}
	sidecarId, err := self.ownSidecarId()
	if err != nil {
		return nil, err
	}
	if deposit.DepositorSidecarId != sidecarId {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE}
	}
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	if !slices.Contains(state.RepoWriters(repoId), sidecarId) {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE}
	}
	digest, err := recordEvsDepositDigest(repoId, deposit)
	if err != nil {
		return nil, err
	}
	self.mergeLock.Lock()
	defer self.mergeLock.Unlock()
	files, err := self.mergeFiles(repoId, migrationId)
	if err != nil {
		return nil, err
	}
	version := uint64(1)
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		head, batch, err := self.openMergeFile(file.name)
		if err != nil {
			return nil, err
		}
		batch.Close()
		switch {
		case head.PushId == deposit.PushId && bytes.Equal(head.Digest, digest):
			// the same deposit again, its first answer lost
			return &RecordStreamCommit{Version: file.version, TimeMillis: head.TimeMs}, nil
		case head.PushId == deposit.PushId:
			return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PUSH_ID_REUSED}
		case head.DepositId == deposit.DepositId:
			return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT}
		}
		version = file.version + 1
	}
	nowMs := self.client.clock.Now().UnixMilli()
	head, err := json.Marshal(&recordEvsMergeDeposit{
		Version: recordEvsMergeVersion, PushId: deposit.PushId, DepositId: deposit.DepositId, Digest: digest,
		AuthVersion: deposit.AuthPin.GetVersion(), AuthChain: deposit.AuthPin.GetChain(), TimeMs: nowMs,
	})
	if err != nil {
		return nil, err
	}
	writer, err := self.store.Create(recordEvsMergePrefix(repoId, &migrationId) + strconv.FormatUint(version, 10))
	if err != nil {
		return nil, err
	}
	defer writer.Close()
	if _, err := writer.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(head))), head...)); err != nil {
		return nil, err
	}
	reader := NewBlobReader(deposit.Batch)
	defer reader.Close()
	if _, err := io.Copy(writer, reader); err != nil {
		return nil, err
	}
	if err := writer.Commit(); err != nil {
		return nil, err
	}
	return &RecordStreamCommit{Version: version, TimeMillis: nowMs}, nil
}

// This device's merge refs of the repo that hold a deposit: see the file header's merge ref row.
func (self *RecordEvsStreams) MergeRefs(ctx context.Context, repoId Id) ([]*RecordMergeHead, error) {
	prefix := recordEvsMergePrefix(repoId, nil)
	sidecarId, err := self.ownSidecarId()
	if err != nil {
		return nil, err
	}
	entries, err := self.store.List(prefix)
	if err != nil {
		return nil, err
	}
	heads := []*RecordMergeHead{}
	for _, entry := range entries {
		migration, _, _ := strings.Cut(strings.TrimPrefix(entry.Name, prefix), "/")
		migrationBytes, err := hex.DecodeString(migration)
		if err != nil {
			return nil, fmt.Errorf("%w: a merge ref of no migration", ErrSidecarStoreFailed)
		}
		migrationId, err := IdFromBytes(migrationBytes)
		if err != nil {
			return nil, fmt.Errorf("%w: a merge ref of no migration", ErrSidecarStoreFailed)
		}
		if !slices.ContainsFunc(heads, func(head *RecordMergeHead) bool { return head.MigrationId == migrationId }) {
			files, err := self.mergeFiles(repoId, migrationId)
			if err != nil {
				return nil, err
			}
			if 0 < len(files) {
				heads = append(heads, &RecordMergeHead{SidecarId: sidecarId, MigrationId: migrationId, Version: files[len(files)-1].version})
			}
		}
	}
	return heads, nil
}

// Each standing deposit of this device's merge ref given to visit in version order, its batch held for that visit
// alone; another depositor's is none here.
func (self *RecordEvsStreams) ReadMergeDeposits(ctx context.Context, repoId Id, depositorSidecarId Id, migrationId Id, visit func(deposit *RecordStreamDepositVersion) error) error {
	sidecarId, err := self.ownSidecarId()
	if err != nil {
		return err
	}
	if depositorSidecarId != sidecarId {
		return nil
	}
	files, err := self.mergeFiles(repoId, migrationId)
	if err != nil {
		return err
	}
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := func() error {
			head, reader, err := self.openMergeFile(file.name)
			if errors.Is(err, ErrSidecarStoreAbsent) {
				// consumed since the listing
				return nil
			}
			if err != nil {
				return err
			}
			defer reader.Close()
			writer := NewBlobWriter(self.store, self.client.newBlobBudget())
			defer writer.Abort()
			if _, err := io.Copy(writer, reader); err != nil {
				return err
			}
			batch, err := writer.Blob()
			if err != nil {
				return err
			}
			defer batch.Close()
			return visit(&RecordStreamDepositVersion{
				Version: file.version, PushId: head.PushId, TimeMillis: head.TimeMs, DepositId: head.DepositId, Batch: batch,
				AuthPin: &bridge.AuthPin{Version: head.AuthVersion, Chain: head.AuthChain},
			})
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

// Removes the named deposits that stand from this device's merge ref of migrationId.
func (self *RecordEvsStreams) ConsumeMerge(ctx context.Context, repoId Id, migrationId Id, consume *RecordStreamConsume) (*RecordStreamCommit, error) {
	if consume == nil || len(consume.DepositIds) == 0 {
		return nil, fmt.Errorf("%w: a merge CONSUME of no deposit", ErrRecordDraftInvalid)
	}
	sidecarId, err := self.ownSidecarId()
	if err != nil {
		return nil, err
	}
	if consume.DepositorSidecarId != sidecarId {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT}
	}
	self.mergeLock.Lock()
	defer self.mergeLock.Unlock()
	files, err := self.mergeFiles(repoId, migrationId)
	if err != nil {
		return nil, err
	}
	consumed := uint64(0)
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		head, reader, err := self.openMergeFile(file.name)
		if err != nil {
			return nil, err
		}
		reader.Close()
		if !slices.Contains(consume.DepositIds, head.DepositId) {
			continue
		}
		if err := self.store.Remove(file.name); err != nil {
			return nil, err
		}
		consumed = file.version
	}
	if consumed == 0 {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT}
	}
	return &RecordStreamCommit{Version: consumed, TimeMillis: self.client.clock.Now().UnixMilli(), ConsumedThrough: consume.ConsumedThrough}, nil
}

// Commits one push of entries to this sidecar's merge stream of migrationId: see the file header's merge stream row.
func (self *RecordEvsStreams) AppendMerged(ctx context.Context, repoId Id, migrationId Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	if migrationId == (Id{}) || push == nil || len(push.Entries) == 0 || len(push.Bodies) != 0 {
		return nil, fmt.Errorf("%w: a merge stream's push of no migration or entry, or of a body file", ErrRecordDraftInvalid)
	}
	sidecarId, err := self.ownSidecarId()
	if err != nil {
		return nil, err
	}
	if push.WriterSidecarId != sidecarId {
		return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE}
	}
	key := recordStreamKey{repoId: repoId, writerSidecarId: push.WriterSidecarId, migrationId: migrationId}
	// only this device writes the stream, so once read open it stays so until CloseMerged
	if !self.mergeStreamKept(key).open {
		head, err := self.mergeStreamHead(ctx, key)
		if err != nil {
			return nil, err
		}
		if head.Moved != nil {
			return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE}
		}
		self.keepMergeStream(key, func(kept *recordEvsMergeStream) { kept.open = true })
	}
	// a listing from before the push may not hold the ref it makes
	self.takeListing(repoId)
	return self.append(ctx, key, push)
}

// Closes this sidecar's merge stream of migrationId: see the file header's close and admin rows.
func (self *RecordEvsStreams) CloseMerged(ctx context.Context, repoId Id, migrationId Id, moved []byte) error {
	refused := func(code protocol.EvsRefusalCode) error { return &RecordStreamRefusal{Code: code} }
	state, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	sidecarId, err := self.ownSidecarId()
	if err != nil {
		return err
	}
	if !EvsRepoAdminIn(state, repoId, sidecarId) {
		return refused(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	}
	_, boundary, err := parseEvsMoved(moved)
	if err != nil || self.settings.MovedMaxByteCount < int64(len(moved)) {
		return refused(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	key := recordStreamKey{repoId: repoId, writerSidecarId: sidecarId, migrationId: migrationId}
	// from here a push asks again whether the stream is open
	self.keepMergeStream(key, func(kept *recordEvsMergeStream) { kept.open = false })
	head, err := self.mergeStreamHead(ctx, key)
	switch {
	case err != nil:
		return err
	case head.Moved != nil && bytes.Equal(head.Moved, moved):
		return nil
	case head.Moved != nil:
		return refused(protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
	case head.Version == 0 || boundary.Version != head.Version || !bytes.Equal(boundary.Chain[:], head.Chain) ||
		boundary.RepoId != repoId || boundary.RefId != head.RefId || boundary.MigrationId != migrationId || boundary.SignerId != sidecarId:
		return refused(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	path, err := RecordBodyPath(recordMergeMovedCounter)
	if err != nil {
		return err
	}
	_, err = self.append(ctx, key, &RecordStreamPush{
		PushId: NewEvsPushId(), WriterSidecarId: sidecarId, AuthPin: state.Pin(),
		Bodies: []*RecordStreamBody{{Path: path, Body: BlobOf(moved)}},
	})
	return err
}

// Files this sidecar's vouch for the ingester's closed merge stream of migrationId: see the file header's vouch row.
func (self *RecordEvsStreams) VouchMerged(ctx context.Context, repoId Id, ingesterSidecarId Id, migrationId Id, moved []byte) error {
	refused := func(code protocol.EvsRefusalCode) error { return &RecordStreamRefusal{Code: code} }
	state, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	sidecarId, err := self.ownSidecarId()
	if err != nil {
		return err
	}
	if !EvsRepoAdminIn(state, repoId, sidecarId) {
		return refused(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	}
	_, vouched, err := parseEvsMoved(moved)
	if err != nil || migrationId == (Id{}) || ingesterSidecarId == (Id{}) || self.settings.MovedMaxByteCount < int64(len(moved)) || vouched.SignerId != sidecarId {
		return refused(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	stream, err := self.mergeStreamHead(ctx, recordStreamKey{repoId: repoId, writerSidecarId: ingesterSidecarId, migrationId: migrationId})
	if err != nil {
		return err
	}
	if _, closed, err := recordMergeClosed(repoId, stream); err != nil || !recordMergeSameBoundary(closed, vouched) {
		return refused(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	key := recordStreamKey{repoId: repoId, writerSidecarId: sidecarId, migrationId: migrationId, vouchedSidecarId: ingesterSidecarId}
	head, err := self.mergeStreamHead(ctx, key)
	if err != nil {
		return err
	}
	if head.Moved != nil {
		if _, stands, err := parseEvsMoved(head.Moved); err != nil || !recordMergeSameBoundary(stands, vouched) {
			return refused(protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
		}
		return nil
	}
	path, err := RecordBodyPath(recordMergeMovedCounter)
	if err != nil {
		return err
	}
	// a listing from before the push does not hold the ref it makes
	self.takeListing(repoId)
	_, err = self.append(ctx, key, &RecordStreamPush{
		PushId: NewEvsPushId(), WriterSidecarId: sidecarId, AuthPin: state.Pin(),
		Bodies: []*RecordStreamBody{{Path: path, Body: BlobOf(moved)}},
	})
	return err
}

// The repo's merge streams, each found by the name its head seals, with the vouches found the same way: see the file
// header's merge stream, close and vouch rows.
func (self *RecordEvsStreams) MergedStreams(ctx context.Context, repoId Id) ([]*RecordMergeHead, error) {
	listed := self.takeListing(repoId)
	if listed == nil {
		var err error
		if listed, err = self.listHeads(ctx, repoId); err != nil {
			return nil, err
		}
	}
	repo := self.client.Repo(repoId)
	keys := newEvsReadKeys(repo)
	heads := []*RecordMergeHead{}
	// each vouch by its signer and the stream it is for
	keyVouches := map[recordStreamKey][]byte{}
	for _, head := range listed {
		if head.GetRefKind() != protocol.EvsRefKind_EVS_REF_OWNED || head.GetVersion() == 0 {
			continue
		}
		key, ok, err := self.mergeStreamKeyOf(ctx, repo, keys, head)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		merged, err := self.mergeStreamHead(ctx, key)
		if err != nil {
			return nil, err
		}
		if key.vouchedSidecarId != (Id{}) {
			keyVouches[key] = merged.Moved
			continue
		}
		heads = append(heads, merged)
	}
	slices.SortFunc(heads, func(a *RecordMergeHead, b *RecordMergeHead) int {
		if order := a.SidecarId.Cmp(b.SidecarId); order != 0 {
			return order
		}
		return a.MigrationId.Cmp(b.MigrationId)
	})
	vouchKeys := slices.SortedFunc(maps.Keys(keyVouches), func(a recordStreamKey, b recordStreamKey) int {
		return a.writerSidecarId.Cmp(b.writerSidecarId)
	})
	for _, key := range vouchKeys {
		// a ref with nothing of a vouch in it, or another's word, vouches for nothing
		if signerId, err := EvsMovedSignerId(keyVouches[key]); err != nil || signerId != key.writerSidecarId {
			continue
		}
		for _, head := range heads {
			if head.Moved != nil && head.SidecarId == key.vouchedSidecarId && head.MigrationId == key.migrationId {
				head.Vouches = append(head.Vouches, keyVouches[key])
			}
		}
	}
	return heads, nil
}

// A merge stream's pushes of entries after afterVersion, to its close.
func (self *RecordEvsStreams) ReadMerged(ctx context.Context, repoId Id, ingesterSidecarId Id, migrationId Id, afterVersion uint64) ([]*RecordStreamVersion, error) {
	if migrationId == (Id{}) {
		return nil, fmt.Errorf("%w: a merge stream of no migration", ErrRecordDraftInvalid)
	}
	key := recordStreamKey{repoId: repoId, writerSidecarId: ingesterSidecarId, migrationId: migrationId}
	versions, err := self.readStreamTo(ctx, key, afterVersion, nil, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	// the close files the stream's one body file
	if i := slices.IndexFunc(versions, func(version *RecordStreamVersion) bool { return len(version.Bodies) != 0 }); 0 <= i {
		CloseRecordStreamVersions(versions[i:])
		versions = versions[:i]
	}
	return versions, nil
}

// Keeps a listing for the merge streams' read that follows it.
func (self *RecordEvsStreams) keepListing(repoId Id, heads []*protocol.EvsHeadSummary) {
	if self.settings.MergeListingKeep <= 0 {
		return
	}
	listing := &recordEvsListing{heads: heads, at: self.client.clock.Now()}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.repoIdListings[repoId] = listing
}

// The listing kept for the repo, given once, nil for none within MergeListingKeep.
func (self *RecordEvsStreams) takeListing(repoId Id) []*protocol.EvsHeadSummary {
	now := self.client.clock.Now()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	listing := self.repoIdListings[repoId]
	delete(self.repoIdListings, repoId)
	if listing == nil || self.settings.MergeListingKeep <= now.Sub(listing.at) {
		return nil
	}
	return listing.heads
}

// The merge stream, or the vouch for one, that a listed owned ref is, false for any other. The name says it, and it must
// name the owner evs lists and be the name of that ref, else the ref is neither. A ref's name never changes, so each is
// opened once.
func (self *RecordEvsStreams) mergeStreamKeyOf(ctx context.Context, repo *EvsRepo, keys *evsReadKeys, head *protocol.EvsHeadSummary) (recordStreamKey, bool, error) {
	refId, err := IdFromBytes(head.GetRefId())
	if err != nil {
		return recordStreamKey{}, false, fmt.Errorf("%w: a listed ref of no id", ErrEvsReplyInvalid)
	}
	ref := recordEvsRef{repoId: repo.repoId, refId: refId}
	known, ok := func() (recordStreamKey, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		known, ok := self.refMergeStreams[ref]
		return known, ok
	}()
	if ok {
		return known, known.migrationId != (Id{}), nil
	}
	ownerId, err := IdFromBytes(head.GetOwnerSidecarId())
	if err != nil {
		return recordStreamKey{}, false, fmt.Errorf("%w: a listed owned ref has no owner", ErrEvsReplyInvalid)
	}
	key := recordStreamKey{repoId: repo.repoId, writerSidecarId: ownerId}
	streamRefId, err := repo.resolveRefId(ctx, key.refName(), nil)
	if err != nil {
		return recordStreamKey{}, false, err
	}
	if streamRefId != refId {
		refName, err := self.ownedRefName(ctx, repo, keys, refId, head)
		if err != nil {
			return recordStreamKey{}, false, err
		}
		named := recordStreamKey{repoId: repo.repoId}
		if ingesterId, migrationId, ok := recordMergeStreamOf(refName); ok {
			named.writerSidecarId, named.migrationId = ingesterId, migrationId
		} else if signerId, migrationId, ingesterId, ok := recordMergeVouchOf(refName); ok {
			named.writerSidecarId, named.migrationId, named.vouchedSidecarId = signerId, migrationId, ingesterId
		}
		if named.migrationId != (Id{}) && named.writerSidecarId == ownerId {
			namedRefId, err := repo.resolveRefId(ctx, refName, nil)
			if err != nil {
				return recordStreamKey{}, false, err
			}
			if namedRefId == refId {
				key = named
			}
		}
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.refMergeStreams[ref] = key
	}()
	return key, key.migrationId != (Id{}), nil
}

// The name a ref's head seals, opened under the generation of the push that made the ref, which is the head's own
// until the repo's key rotates; nil for one that does not open, which no reader can name.
func (self *RecordEvsStreams) ownedRefName(ctx context.Context, repo *EvsRepo, keys *evsReadKeys, refId Id, head *protocol.EvsHeadSummary) ([]byte, error) {
	open := func(generation uint64) ([]byte, error) {
		manifest, err := keys.manifest(ctx, generation)
		if err != nil {
			return nil, err
		}
		refName, err := EvsOpenRefName(manifest, refId, head.GetSealedRefName())
		if errors.Is(err, ErrEvsSealInvalid) {
			return nil, nil
		}
		return refName, err
	}
	refName, err := open(head.GetGeneration())
	if err != nil || refName != nil {
		return refName, err
	}
	first, err := self.client.verifier.Walk(ctx, repo.repoId, refId, 0, EvsChainStart(repo.repoId, refId), 1)
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	if len(first) == 0 {
		return nil, nil
	}
	if generation := first[0].Statement.Push.GetGeneration(); generation != head.GetGeneration() {
		return open(generation)
	}
	return nil, nil
}

// A merge stream's verified head as its readers are told it, with its EvsMoved once closed: see the file header's
// close row. Version 0 for a stream with nothing in it.
func (self *RecordEvsStreams) mergeStreamHead(ctx context.Context, key recordStreamKey) (*RecordMergeHead, error) {
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	repo := self.client.Repo(key.repoId)
	refId, err := repo.resolveRefId(ctx, key.refName(), nil)
	if err != nil {
		return nil, err
	}
	replay := self.savedReplay(key)
	var start *recordStreamWalk
	if replay != nil {
		start = replay.walk
	}
	head, walk, err := self.streamHead(ctx, repo, refId, key, start, nil)
	if err != nil {
		return nil, err
	}
	merged := &RecordMergeHead{
		SidecarId: key.writerSidecarId, MigrationId: key.migrationId, Version: head.Version, Chain: bytes.Clone(head.Chain[:]), RefId: refId,
	}
	if head.Version == 0 {
		return merged, nil
	}
	if replay == nil || replay.through != head.Version || replay.chain != head.Chain {
		if replay, err = self.replayStream(ctx, repo, refId, key, replay, head, walk); err != nil {
			return nil, err
		}
	}
	if replay.bodyVersion == 0 {
		return merged, nil
	}
	kept := self.mergeStreamKept(key)
	if kept.closeVersion != replay.bodyVersion {
		if kept, err = self.readMergeClose(ctx, repo, refId, key, replay.bodyVersion); err != nil {
			return nil, err
		}
	}
	merged.Moved = bytes.Clone(kept.moved)
	if !replay.filedAfterBody {
		merged.Version, merged.Chain = kept.closeVersion-1, bytes.Clone(kept.chain)
	}
	return merged, nil
}

// Replays a stream's pushes past what saved, the replay head was walked on from, holds, through head, and keeps the
// replay with that walk.
func (self *RecordEvsStreams) replayStream(ctx context.Context, repo *EvsRepo, refId Id, key recordStreamKey, saved *recordStreamReplay, head *EvsVerifiedHead, walk *recordStreamWalk) (*recordStreamReplay, error) {
	replay := streamReplayOf(saved, key, head)
	keys := newEvsReadKeys(repo)
	epochCounters := map[uint64]*recordStreamCounters{}
	countersOf := func(pathEpoch uint64) (*recordStreamCounters, error) {
		if counters := epochCounters[pathEpoch]; counters != nil {
			return counters, nil
		}
		counters, err := recordStreamCountersAt(ctx, keys, pathEpoch)
		if err != nil {
			return nil, err
		}
		epochCounters[pathEpoch] = counters
		return counters, nil
	}
	for _, statement := range head.Statements {
		if statement.Version <= replay.through {
			continue
		}
		payload, err := repo.pushPayload(ctx, head, statement)
		if err != nil {
			return nil, recordEvsRefusal(err)
		}
		if err := self.replayPush(replay, key.repoId, refId, statement, payload, countersOf); err != nil {
			return nil, err
		}
	}
	self.keepStreamReplay(key, replay, walk)
	return replay, nil
}

// The close of a merge stream at closeVersion: the EvsMoved its push filed, empty for a push that filed no such file,
// which no reader takes, and the chain of the version before it.
func (self *RecordEvsStreams) readMergeClose(ctx context.Context, repo *EvsRepo, refId Id, key recordStreamKey, closeVersion uint64) (*recordEvsMergeStream, error) {
	path, err := RecordBodyPath(recordMergeMovedCounter)
	if err != nil {
		return nil, err
	}
	closed := &recordEvsMergeStream{closeVersion: closeVersion, moved: []byte{}}
	body := &recordStreamBodyRead{version: closeVersion, path: path}
	defer func() { body.segments.close() }()
	err = self.readBody(ctx, key, body)
	if code, ok := RecordStreamRefusalCode(err); err != nil && !(ok && code == protocol.EvsRefusalCode_EVS_REFUSAL_NOT_FOUND) {
		return nil, err
	}
	if err == nil {
		defer body.content.Close()
		if body.content.Size() <= self.settings.MovedMaxByteCount {
			if closed.moved, err = RecordStreamBytes(body.content); err != nil {
				return nil, err
			}
		}
	}
	start := EvsChainStart(key.repoId, refId)
	closed.chain = start[:]
	if 1 < closeVersion {
		before, err := self.client.verifier.Walk(ctx, key.repoId, refId, 0, start, closeVersion-1)
		if err != nil {
			return nil, recordEvsRefusal(err)
		}
		chain := before[len(before)-1].Chain
		closed.chain = chain[:]
	}
	self.keepMergeStream(key, func(kept *recordEvsMergeStream) { *kept = *closed })
	return closed, nil
}

// What the binding keeps of key's merge stream, nothing for one it has not read.
func (self *RecordEvsStreams) mergeStreamKept(key recordStreamKey) *recordEvsMergeStream {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if kept := self.mergeStreams[key]; kept != nil {
		copied := *kept
		return &copied
	}
	return &recordEvsMergeStream{}
}

// Changes what the binding keeps of key's merge stream.
func (self *RecordEvsStreams) keepMergeStream(key recordStreamKey, change func(kept *recordEvsMergeStream)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	kept := self.mergeStreams[key]
	if kept == nil {
		kept = &recordEvsMergeStream{}
		self.mergeStreams[key] = kept
	}
	change(kept)
}

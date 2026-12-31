//go:build !ios_extension

// RecordMergeStreams over evs's refs (record_seam.go): how a vault merge's sessions reach a store on evs, with no route
// and no ref kind of their own (STORE-MOVE.md's second device's storage).
//
//	stream    ur/<sidecar_id>/merge/<migration_id>, one more owned ref of its ingester's. evs takes it as it takes a
//	          record stream: the owner's pushes alone, at rw, creating paths only. It is written, walked, replayed and
//	          read by record_evs.go's own code, under a key of its own
//	deposits  no ref: a sealed file each in this binding's store, evs-merge/<repo>.<migration>.<version>.<deposit>.
//	          <push>, a header and then the batch, whole at once or not at all. So the merge ref is this device's alone,
//	          and a merge writes each entry to evs once. A file that doesn't read is taken away and its read fails: the
//	          next run finds the entry in the source again. The same holds for a folder that is lost
//	slot      evs wants a key in each push's slot object, and a push of entries that the source erased brings none. It
//	          goes with no slot, as the close and a vouch do
//	close     the stream's last push: one file, s/<1>, which no other push of a merge stream creates, holding the Signed
//	          EvsMoved and the keys of the writers vouched for. Creates-only lets it stand once. Its push id starts with
//	          a mark of the ref, so a reader finds it in the statements it walked and fetches no other payload for it.
//	          The head a binding answers for a closed stream is the one before that push, which the EvsMoved names, and
//	          whatever comes after it is never read
//	vouch     another repo admin's EvsMoved of a closed stream's boundary, held to the admin row as the close is: the one
//	          push, in the close's form, of an owned ref of its signer's, ur/<sidecar_id>/merge-vouch/<migration_id>/
//	          <ingester's sidecar_id>. It is no ref of the stream's, which its ingester alone may push. A listed owned
//	          ref that holds a close is held to the vouches' names for the closed streams found with it
//	admin     evs asks a stream's push for rw alone, so the binding holds a close and a vouch to the caller's standing as
//	          a repo admin in its verified state, as each reader holds the EvsMoved's signer
//	find      an owned ref's name isn't in its head, so a listed one is held to the names this device can make: the
//	          log's merge entries, its own migrations, and else what a close found in it names. An open stream of
//	          another sidecar's that no entry names isn't listed. Nobody reads one
//	order     one append or close at a time here, so nothing lands between the head an EvsMoved names and the close.
//	          Two processes of one sidecar meet at the next e/<n>, or at s/<1>: one of them is PATH_CONFLICT, and its
//	          next run goes on from what stands
//
// A repo that is no vault holds no merge stream, and is never asked for one. Streams lists the refs and the merge
// streams' discovery that follows it within MergeListingKeep takes that listing, so a log's sync asks once.
//
// Incomplete: a merge that is given up leaves its deposits' files in the sealed store until their migration runs again.

package sidecar

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

var _ RecordMergeStreams = (*RecordEvsStreams)(nil)

const (
	// a merge stream's ref name after its ingester's ur/<Id.String()>/, and before its migration's Id.String()
	recordMergeStreamRefNameRest = "merge/"
	// a vouch's ref name after its signer's ur/<Id.String()>/, and before the migration's and the ingester's Id.String()
	recordMergeVouchRefNameRest = "merge-vouch/"
	recordEvsMergeDirectory     = "evs-merge/"
	// a migration this binding pushed a merge stream of, after the repo and the migration
	recordEvsMergeStreamFile = "stream"
	recordEvsMergeVersion    = 1
	// the counter of the body path that holds a close, s/<1>
	recordEvsMergeCloseCounter = 1
	// how much of a close's push id is its ref's mark, the rest drawn
	recordEvsMergeMarkByteCount = 8
	// a deposit's version in a file name, so names sort by it
	recordEvsMergeVersionDigitCount = 20
	// the most a deposit's header and a close take: 256 keys of 2 KB as JSON are 0.7 MiB
	recordEvsMergeHeaderByteCount = 64 * 1024
	recordEvsMergeCloseByteCount  = 2 * 1024 * 1024
	// the mark's label
	recordEvsMergeMarkLabel = "urnetwork-sidecar-v1/record-merge-close\x00"
)

// A merge stream's close, as its last file holds it.
type recordEvsMergeClose struct {
	Version    int      `json:"version"`
	Moved      []byte   `json:"moved"`
	WriterKeys [][]byte `json:"writer_keys,omitempty"`
}

// What a look for a merge stream's close found at one head of its ref.
type recordEvsMergeLook struct {
	version uint64
	chain   [sha256.Size]byte
	// the head before the closing push, and what that push holds; closed false for an open stream
	closed        bool
	closedVersion uint64
	closedChain   [sha256.Size]byte
	moved         []byte
	writerKeys    [][]byte
}

// A waiting deposit's header, before its batch in its file.
type recordEvsMergeDeposit struct {
	Version    int    `json:"version"`
	PushId     Id     `json:"push_id"`
	DepositId  Id     `json:"deposit_id"`
	Digest     []byte `json:"digest"`
	TimeMs     int64  `json:"time_ms"`
	PinVersion uint64 `json:"pin_version"`
	PinChain   []byte `json:"pin_chain"`
}

// A waiting deposit's file, by its name.
type recordEvsMergeFile struct {
	name        string
	migrationId Id
	version     uint64
	depositId   Id
	pushId      Id
}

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

// The merge stream that a ref was found to be.
type recordEvsMergeName struct {
	ingesterSidecarId Id
	migrationId       Id
}

// A repo's refs as a read of its streams listed them, and when.
type recordEvsListing struct {
	heads []*protocol.EvsHeadSummary
	at    time.Time
}

// The refusal a merge call answers on its own, as evs answers a ref's.
func recordEvsMergeRefusal(code protocol.EvsRefusalCode) error {
	return &RecordStreamRefusal{Code: code}
}

// How the push id of refId's close starts.
func recordEvsMergeMark(repoId Id, refId Id) []byte {
	digest := sha256.New()
	digest.Write([]byte(recordEvsMergeMarkLabel))
	digest.Write(repoId[:])
	digest.Write(refId[:])
	return digest.Sum(nil)[:recordEvsMergeMarkByteCount]
}

// The key of a merge stream, by its ingester and migration.
func (self *RecordEvsStreams) mergeKey(ctx context.Context, repoId Id, sidecarId Id, migrationId Id) (recordStreamKey, error) {
	refId, err := self.client.Repo(repoId).resolveRefId(ctx, recordMergeStreamRefName(sidecarId, migrationId), nil)
	if err != nil {
		return recordStreamKey{}, err
	}
	return recordStreamKey{repoId: repoId, writerSidecarId: sidecarId, mergeRefId: refId}, nil
}

// Whether the state says that repoId is no vault, so that it holds no merge stream.
func (self *RecordEvsStreams) noMergeRepo(repoId Id) bool {
	state, err := self.client.verifier.config()
	if err != nil {
		return false
	}
	repo := state.Repo(repoId)
	return repo != nil && repo.GetKind() != protocol.RepoKind_REPO_KIND_VAULT
}

// Keeps Streams' listing of a vault for the merge streams' read that follows it.
func (self *RecordEvsStreams) keepListing(repoId Id, heads []*protocol.EvsHeadSummary) {
	if self.settings.MergeListingKeep <= 0 || self.noMergeRepo(repoId) {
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

// The merge ref's own deposit: a sealed file of this device's (the file header's deposits row).
func (self *RecordEvsStreams) MergeDeposit(ctx context.Context, repoId Id, migrationId Id, deposit *RecordStreamDeposit) (*RecordStreamCommit, error) {
	if migrationId == (Id{}) || deposit == nil || deposit.DepositId == (Id{}) || deposit.Batch == nil || deposit.AuthPin == nil {
		return nil, fmt.Errorf("%w: a merge deposit of no migration, id, batch or pin", ErrRecordDraftInvalid)
	}
	sidecarId, err := self.sidecarId()
	if err != nil {
		return nil, err
	}
	if deposit.DepositorSidecarId != sidecarId {
		return nil, recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE)
	}
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	if !slices.Contains(state.RepoWriters(repoId), sidecarId) {
		// as evs asks a deposit's sidecar for the right to write what it will push
		return nil, recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	}
	if deposit.Batch.Size() == 0 {
		return nil, recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	digest, err := func() ([]byte, error) {
		reader := NewBlobReader(deposit.Batch)
		defer reader.Close()
		digest := sha256.New()
		_, err := io.Copy(digest, reader)
		return digest.Sum(nil), err
	}()
	if err != nil {
		return nil, err
	}
	self.mergeLock.Lock()
	defer self.mergeLock.Unlock()
	files, err := self.mergeFiles(repoId, &migrationId)
	if err != nil {
		return nil, err
	}
	version := uint64(1)
	for _, file := range files {
		version = max(version, file.version+1)
		if file.depositId != deposit.DepositId && file.pushId != deposit.PushId {
			continue
		}
		header, reader, err := self.openMergeDeposit(file)
		if err != nil {
			return nil, err
		}
		reader.Close()
		switch {
		case file.pushId != deposit.PushId:
			return nil, recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
		case file.depositId != deposit.DepositId || !bytes.Equal(header.Digest, digest):
			return nil, &RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_PUSH_ID_REUSED, Recorded: true}
		}
		return &RecordStreamCommit{Version: file.version, TimeMillis: header.TimeMs}, nil
	}
	header := &recordEvsMergeDeposit{
		Version: recordEvsMergeVersion, PushId: deposit.PushId, DepositId: deposit.DepositId, Digest: digest,
		TimeMs:     self.client.clock.Now().UnixMilli(),
		PinVersion: deposit.AuthPin.GetVersion(), PinChain: deposit.AuthPin.GetChain(),
	}
	headerBytes, err := json.Marshal(header)
	if err != nil {
		return nil, err
	}
	name := recordEvsMergePrefix(repoId, &migrationId) + fmt.Sprintf("%0*d", recordEvsMergeVersionDigitCount, version) + "." +
		hex.EncodeToString(deposit.DepositId[:]) + "." + hex.EncodeToString(deposit.PushId[:])
	err = self.writeMergeFile(name, func(writer io.Writer) error {
		if _, err := writer.Write(binary.BigEndian.AppendUint32(nil, uint32(len(headerBytes)))); err != nil {
			return err
		}
		if _, err := writer.Write(headerBytes); err != nil {
			return err
		}
		reader := NewBlobReader(deposit.Batch)
		defer reader.Close()
		_, err := io.Copy(writer, reader)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &RecordStreamCommit{Version: version, TimeMillis: header.TimeMs}, nil
}

// This device's merge refs with a deposit waiting, by migration.
func (self *RecordEvsStreams) MergeRefs(ctx context.Context, repoId Id) ([]*RecordMergeHead, error) {
	files, err := self.mergeFiles(repoId, nil)
	if err != nil {
		return nil, err
	}
	sidecarId, err := self.sidecarId()
	if err != nil {
		return nil, err
	}
	migrationIdHeads := map[Id]*RecordMergeHead{}
	heads := []*RecordMergeHead{}
	for _, file := range files {
		head := migrationIdHeads[file.migrationId]
		if head == nil {
			head = &RecordMergeHead{SidecarId: sidecarId, MigrationId: file.migrationId}
			migrationIdHeads[file.migrationId] = head
			heads = append(heads, head)
		}
		head.Version = max(head.Version, file.version)
	}
	return heads, nil
}

// Each waiting deposit of this device's merge ref in version order, its batch opened for its visit alone. Another
// device's ref holds none here.
func (self *RecordEvsStreams) ReadMergeDeposits(ctx context.Context, repoId Id, depositorSidecarId Id, migrationId Id, visit func(deposit *RecordStreamDepositVersion) error) error {
	sidecarId, err := self.sidecarId()
	if err != nil {
		return err
	}
	if depositorSidecarId != sidecarId {
		return nil
	}
	files, err := self.mergeFiles(repoId, &migrationId)
	if err != nil {
		return err
	}
	budget := self.client.newBlobBudget()
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := func() error {
			header, batch, err := self.readMergeDeposit(budget, file)
			if errors.Is(err, ErrSidecarStoreAbsent) {
				// consumed meanwhile
				return nil
			}
			if err != nil {
				return err
			}
			defer batch.Close()
			return visit(&RecordStreamDepositVersion{
				Version: file.version, PushId: file.pushId, TimeMillis: header.TimeMs, DepositId: file.depositId, Batch: batch,
				AuthPin: &bridge.AuthPin{Version: header.PinVersion, Chain: header.PinChain},
			})
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

// Takes the named deposits' files away. PATH_CONFLICT where none of them stands.
func (self *RecordEvsStreams) ConsumeMerge(ctx context.Context, repoId Id, migrationId Id, consume *RecordStreamConsume) (*RecordStreamCommit, error) {
	if consume == nil {
		return nil, fmt.Errorf("%w: no CONSUME", ErrRecordDraftInvalid)
	}
	self.mergeLock.Lock()
	defer self.mergeLock.Unlock()
	sidecarId, err := self.sidecarId()
	if err != nil {
		return nil, err
	}
	files := []*recordEvsMergeFile{}
	if consume.DepositorSidecarId == sidecarId {
		var err error
		if files, err = self.mergeFiles(repoId, &migrationId); err != nil {
			return nil, err
		}
	}
	version := uint64(0)
	for _, file := range files {
		if !slices.Contains(consume.DepositIds, file.depositId) {
			continue
		}
		if err := self.store.Remove(file.name); err != nil {
			return nil, err
		}
		version = max(version, file.version)
	}
	if version == 0 {
		return nil, recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
	}
	return &RecordStreamCommit{Version: version, TimeMillis: self.client.clock.Now().UnixMilli(), ConsumedThrough: consume.ConsumedThrough}, nil
}

// Commits push to this sidecar's merge stream of migrationId, as Append to its record stream (the file header's stream
// and slot rows). REF_MODE once it is closed.
func (self *RecordEvsStreams) AppendMerged(ctx context.Context, repoId Id, migrationId Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	if migrationId == (Id{}) || push == nil || len(push.Entries) == 0 || push.AuthPin == nil || 0 < len(push.Bodies) {
		return nil, fmt.Errorf("%w: a merge stream's push of no migration, entry or pin, or with a body file", ErrRecordDraftInvalid)
	}
	sidecarId, err := self.sidecarId()
	if err != nil {
		return nil, err
	}
	if push.WriterSidecarId != sidecarId {
		return nil, recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE)
	}
	self.mergeLock.Lock()
	defer self.mergeLock.Unlock()
	// a listing that waits is older than this push, which may make the ref
	defer self.takeListing(repoId)
	key, err := self.mergeKey(ctx, repoId, push.WriterSidecarId, migrationId)
	if err != nil {
		return nil, err
	}
	// a stream seen open stays so until this binding closes it: walked for a close once, never at each push
	if open := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.mergeRefIdOpen[key.mergeRefId]
	}(); !open {
		_, look, err := self.mergeLook(ctx, key)
		if err != nil {
			return nil, err
		}
		if look.closed {
			return nil, recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_REF_MODE)
		}
		// named before the first push, so this device finds its open stream again without the log's merge entry
		if err := self.writeMergeFile(recordEvsMergePrefix(repoId, &migrationId)+recordEvsMergeStreamFile, func(io.Writer) error { return nil }); err != nil {
			return nil, err
		}
		self.setMergeOpen(key, true)
	}
	return self.appendTo(ctx, repoId, recordMergeStreamRefName(push.WriterSidecarId, migrationId), &migrationId, push)
}

// Closes this sidecar's merge stream of migrationId with its last push (the file header's close row). A state in which
// this sidecar administers no such vault is SCOPE before anything is sent, since evs takes the push at rw.
func (self *RecordEvsStreams) CloseMerged(ctx context.Context, repoId Id, migrationId Id, moved []byte, writerKeys [][]byte) error {
	state, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	sidecarId, err := self.sidecarId()
	if err != nil {
		return err
	}
	if !EvsRepoAdminIn(state, repoId, sidecarId) {
		return recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	}
	self.mergeLock.Lock()
	defer self.mergeLock.Unlock()
	key, err := self.mergeKey(ctx, repoId, sidecarId, migrationId)
	if err != nil {
		return err
	}
	head, look, err := self.mergeLook(ctx, key)
	if err != nil {
		return err
	}
	if look.closed {
		if bytes.Equal(look.moved, moved) && slices.EqualFunc(look.writerKeys, writerKeys, bytes.Equal) {
			return nil
		}
		return recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
	}
	_, boundary, err := parseEvsMoved(moved)
	if err != nil || head.Version == 0 || boundary.RepoId != repoId || boundary.RefId != key.mergeRefId ||
		boundary.MigrationId != migrationId || boundary.SignerId != sidecarId || boundary.Version != head.Version || boundary.Chain != head.Chain {
		return recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	pin := boundary.Auth
	if pin == nil {
		pin = state.Pin()
	}
	err = self.pushMergeClose(ctx, key, recordMergeStreamRefName(sidecarId, migrationId), migrationId, pin, &recordEvsMergeClose{Moved: moved, WriterKeys: writerKeys})
	// also after an answer that never came, when the stream may be closed: the next push looks again
	self.setMergeOpen(key, false)
	if err != nil {
		return err
	}
	// a closed stream names its migration itself
	return self.store.Remove(recordEvsMergePrefix(repoId, &migrationId) + recordEvsMergeStreamFile)
}

// Files closing as the last push of key's ref, refName, one of this sidecar's own (the file header's close and vouch
// rows).
func (self *RecordEvsStreams) pushMergeClose(ctx context.Context, key recordStreamKey, refName []byte, migrationId Id, pin *bridge.AuthPin, closing *recordEvsMergeClose) error {
	closing.Version = recordEvsMergeVersion
	content, err := json.Marshal(closing)
	if err != nil {
		return err
	}
	if recordEvsMergeCloseByteCount < len(content) {
		return recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	path, err := RecordBodyPath(recordEvsMergeCloseCounter)
	if err != nil {
		return err
	}
	pushId := Id{}
	mark := recordEvsMergeMark(key.repoId, key.mergeRefId)
	copy(pushId[:], mark)
	if _, err := rand.Read(pushId[len(mark):]); err != nil {
		return err
	}
	_, err = self.appendTo(ctx, key.repoId, refName, &migrationId, &RecordStreamPush{
		PushId: pushId, WriterSidecarId: key.writerSidecarId, AuthPin: pin,
		Bodies: []*RecordStreamBody{{Path: path, Body: BlobOf(content)}},
	})
	return err
}

// Files this sidecar's vouch for the ingester's closed merge stream of migrationId (the file header's vouch and admin
// rows). One that stands for the same boundary is left as it is.
func (self *RecordEvsStreams) VouchMerged(ctx context.Context, repoId Id, ingesterSidecarId Id, migrationId Id, moved []byte) error {
	state, err := self.client.verifier.config()
	if err != nil {
		return err
	}
	sidecarId, err := self.sidecarId()
	if err != nil {
		return err
	}
	if !EvsRepoAdminIn(state, repoId, sidecarId) {
		return recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_SCOPE)
	}
	_, vouched, err := parseEvsMoved(moved)
	if err != nil || migrationId == (Id{}) || ingesterSidecarId == (Id{}) || vouched.SignerId != sidecarId {
		return recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	self.mergeLock.Lock()
	defer self.mergeLock.Unlock()
	streamKey, err := self.mergeKey(ctx, repoId, ingesterSidecarId, migrationId)
	if err != nil {
		return err
	}
	head, look, err := self.mergeLook(ctx, streamKey)
	if err != nil {
		return err
	}
	if _, closed, err := recordMergeClosed(repoId, look.mergeHead(streamKey, migrationId, head)); err != nil || !recordMergeSameBoundary(closed, vouched) {
		return recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_INVALID)
	}
	refName := recordMergeVouchRefName(sidecarId, migrationId, ingesterSidecarId)
	refId, err := self.client.Repo(repoId).resolveRefId(ctx, refName, nil)
	if err != nil {
		return err
	}
	key := recordStreamKey{repoId: repoId, writerSidecarId: sidecarId, mergeRefId: refId}
	_, stands, err := self.mergeLook(ctx, key)
	if err != nil {
		return err
	}
	if stands.closed {
		if _, boundary, err := parseEvsMoved(stands.moved); err != nil || !recordMergeSameBoundary(boundary, vouched) {
			return recordEvsMergeRefusal(protocol.EvsRefusalCode_EVS_REFUSAL_PATH_CONFLICT)
		}
		return nil
	}
	// a listing that waits is older than the push, which makes the ref
	defer self.takeListing(repoId)
	return self.pushMergeClose(ctx, key, refName, migrationId, state.Pin(), &recordEvsMergeClose{Moved: moved})
}

// Notes whether this binding may push to its merge stream without looking for a close.
func (self *RecordEvsStreams) setMergeOpen(key recordStreamKey, open bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if open {
		self.mergeRefIdOpen[key.mergeRefId] = true
	} else {
		delete(self.mergeRefIdOpen, key.mergeRefId)
	}
}

// The vault's merge streams that this device can name (the file header's find row), each at the head its EvsMoved names
// once closed.
func (self *RecordEvsStreams) MergedStreams(ctx context.Context, repoId Id) ([]*RecordMergeHead, error) {
	merged := []*RecordMergeHead{}
	if self.noMergeRepo(repoId) {
		return merged, nil
	}
	heads := self.takeListing(repoId)
	if heads == nil {
		var err error
		if heads, err = self.listHeads(ctx, repoId); err != nil {
			return nil, err
		}
	}
	repo := self.client.Repo(repoId)
	var refIdMigrationIds map[Id]Id
	// the refs that hold a close and are no stream's: vouches, each held to its name below
	type vouch struct {
		signerId    Id
		refId       Id
		migrationId Id
		moved       []byte
	}
	vouches := []*vouch{}
	for _, listed := range heads {
		if listed.GetRefKind() != protocol.EvsRefKind_EVS_REF_OWNED || listed.GetRefMode() != protocol.EvsRefMode_EVS_REF_FILE {
			continue
		}
		ownerId, err1 := IdFromBytes(listed.GetOwnerSidecarId())
		refId, err2 := IdFromBytes(listed.GetRefId())
		if err := errors.Join(err1, err2); err != nil {
			return nil, fmt.Errorf("%w: a listed owned ref has no owner or id", ErrEvsReplyInvalid)
		}
		recordRefId, err := repo.resolveRefId(ctx, RecordStreamRefName(ownerId), nil)
		if err != nil {
			return nil, err
		}
		if refId == recordRefId {
			continue
		}
		if refIdMigrationIds == nil {
			if refIdMigrationIds, err = self.mergeMigrations(ctx, repoId); err != nil {
				return nil, err
			}
		}
		key := recordStreamKey{repoId: repoId, writerSidecarId: ownerId, mergeRefId: refId}
		head, look, err := self.mergeLook(ctx, key)
		if errors.Is(err, ErrGkmAuthAhead) {
			merged = append(merged, &RecordMergeHead{SidecarId: ownerId, RefId: refId, Ahead: true})
			continue
		} else if err != nil {
			return nil, err
		}
		if head.Version == 0 {
			continue
		}
		migrationId, named := refIdMigrationIds[refId]
		if !named && look.closed {
			// by its own close, whose name for it has to give this ref
			if _, boundary, err := parseEvsMoved(look.moved); err == nil {
				closedKey, err := self.mergeKey(ctx, repoId, ownerId, boundary.MigrationId)
				if err != nil {
					return nil, err
				}
				migrationId, named = boundary.MigrationId, closedKey == key
				if !named && boundary.SignerId == ownerId {
					// another's word vouches for nothing
					vouches = append(vouches, &vouch{signerId: ownerId, refId: refId, migrationId: boundary.MigrationId, moved: look.moved})
				}
			}
		}
		if !named {
			continue
		}
		self.noteMergeName(recordEvsRef{repoId: repoId, refId: refId}, recordEvsMergeName{ingesterSidecarId: ownerId, migrationId: migrationId})
		stream := look.mergeHead(key, migrationId, head)
		merged = append(merged, stream)
	}
	slices.SortFunc(merged, func(a *RecordMergeHead, b *RecordMergeHead) int {
		if order := a.SidecarId.Cmp(b.SidecarId); order != 0 {
			return order
		}
		return a.MigrationId.Cmp(b.MigrationId)
	})
	slices.SortFunc(vouches, func(a *vouch, b *vouch) int { return a.signerId.Cmp(b.signerId) })
	for _, vouch := range vouches {
		for _, stream := range merged {
			if stream.Moved == nil || stream.MigrationId != vouch.migrationId {
				continue
			}
			refId, err := repo.resolveRefId(ctx, recordMergeVouchRefName(vouch.signerId, stream.MigrationId, stream.SidecarId), nil)
			if err != nil {
				return nil, err
			}
			if refId == vouch.refId {
				stream.Vouches = append(stream.Vouches, bytes.Clone(vouch.moved))
			}
		}
	}
	return merged, nil
}

// Keeps which merge stream a ref is, for what evs lost of it (StreamRefId).
func (self *RecordEvsStreams) noteMergeName(ref recordEvsRef, name recordEvsMergeName) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.refMergeStreams[ref] = name
}

// The merge stream of key as its readers are told it: at the head its EvsMoved names once closed, else at head.
func (self *recordEvsMergeLook) mergeHead(key recordStreamKey, migrationId Id, head *EvsVerifiedHead) *RecordMergeHead {
	stream := &RecordMergeHead{SidecarId: key.writerSidecarId, MigrationId: migrationId, Version: head.Version, Chain: bytes.Clone(head.Chain[:]), RefId: key.mergeRefId}
	if self.closed {
		stream.Version, stream.Chain = self.closedVersion, bytes.Clone(self.closedChain[:])
		stream.Moved = append([]byte{}, self.moved...)
		for _, writerKey := range self.writerKeys {
			stream.WriterKeys = append(stream.WriterKeys, bytes.Clone(writerKey))
		}
	}
	return stream
}

// The merge streams' refs this device can name without reading them: the log's merge entries' and its own.
func (self *RecordEvsStreams) mergeMigrations(ctx context.Context, repoId Id) (map[Id]Id, error) {
	refIdMigrationIds := map[Id]Id{}
	add := func(sidecarId Id, migrationId Id) error {
		key, err := self.mergeKey(ctx, repoId, sidecarId, migrationId)
		if err != nil {
			return err
		}
		refIdMigrationIds[key.mergeRefId] = migrationId
		return nil
	}
	state, err := self.client.verifier.config()
	if err != nil {
		return nil, err
	}
	if entries, ok := state.(interface{ HostedStoreMerges() []ConfigHostedMerge }); ok {
		for _, merge := range entries.HostedStoreMerges() {
			if err := add(merge.SidecarId, merge.MigrationId); err != nil {
				return nil, err
			}
		}
	}
	prefix := recordEvsMergePrefix(repoId, nil)
	files, err := self.store.List(prefix)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		migrationText, rest, _ := strings.Cut(strings.TrimPrefix(file.Name, prefix), ".")
		if migrationId, ok := recordEvsMergeId(migrationText); ok && rest == recordEvsMergeStreamFile {
			sidecarId, err := self.sidecarId()
			if err != nil {
				return nil, err
			}
			if err := add(sidecarId, migrationId); err != nil {
				return nil, err
			}
		}
	}
	return refIdMigrationIds, nil
}

// A merge stream's versions after afterVersion, as record_evs.go reads a stream's, up to its close.
func (self *RecordEvsStreams) ReadMerged(ctx context.Context, repoId Id, ingesterSidecarId Id, migrationId Id, afterVersion uint64) ([]*RecordStreamVersion, error) {
	if migrationId == (Id{}) {
		return nil, fmt.Errorf("%w: a merge stream of no migration", ErrRecordDraftInvalid)
	}
	key, err := self.mergeKey(ctx, repoId, ingesterSidecarId, migrationId)
	if err != nil {
		return nil, err
	}
	versions, err := self.readStreamTo(ctx, key, afterVersion, nil, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	mark := recordEvsMergeMark(repoId, key.mergeRefId)
	for i, version := range versions {
		if bytes.HasPrefix(version.PushId[:], mark) {
			CloseRecordStreamVersions(versions[i:])
			return versions[:i], nil
		}
	}
	return versions, nil
}

// The merge ref's verified head, and what its history says of its close: looked for once at each head.
func (self *RecordEvsStreams) mergeLook(ctx context.Context, key recordStreamKey) (*EvsVerifiedHead, *recordEvsMergeLook, error) {
	ctx, _ = self.client.http.withQueueEndpoint(ctx)
	repo := self.client.Repo(key.repoId)
	kept := func() *recordEvsMergeLook {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.mergeKeyCloses[key]
	}()
	var start *recordStreamWalk
	if kept != nil {
		start = self.savedWalk(key)
	}
	head, _, err := self.streamHead(ctx, repo, key.mergeRefId, key, start, true, nil)
	if err != nil {
		return nil, nil, err
	}
	if head.page {
		// its close may lie past what this device can judge yet
		return nil, nil, recordStreamPartRefused(head)
	}
	if head.Version == 0 {
		return head, &recordEvsMergeLook{}, nil
	}
	if kept != nil && kept.version == head.Version && kept.chain == head.Chain {
		return head, kept, nil
	}
	statements, chain := head.Statements, EvsChainStart(key.repoId, key.mergeRefId)
	switch {
	case head.FromVersion == 0 && uint64(len(statements)) == head.Version:
	case kept != nil && !kept.closed && 0 < kept.version && kept.version == head.FromVersion && kept.chain == head.fromChain:
		// no close stands through the head looked at last, which this walk went on from
		chain = kept.chain
	default:
		statements, err = self.client.verifier.Walk(ctx, key.repoId, key.mergeRefId, 0, chain, head.Version)
		if err != nil {
			return nil, nil, recordEvsRefusal(err)
		}
	}
	look := &recordEvsMergeLook{version: head.Version, chain: head.Chain}
	mark := recordEvsMergeMark(key.repoId, key.mergeRefId)
	for _, statement := range statements {
		if !bytes.HasPrefix(statement.Statement.Push.GetPushId(), mark) {
			chain = statement.Chain
			continue
		}
		look.closed, look.closedVersion, look.closedChain = true, statement.Version-1, chain
		closing, err := self.readMergeClose(ctx, key, head, statement)
		if err != nil {
			return nil, nil, err
		}
		if closing != nil {
			look.moved, look.writerKeys = closing.Moved, closing.WriterKeys
		}
		break
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.mergeKeyCloses[key] = look
	return head, look, nil
}

// The close that statement's push holds, nil for one that is out of shape, which every reader then refuses.
func (self *RecordEvsStreams) readMergeClose(ctx context.Context, key recordStreamKey, head *EvsVerifiedHead, statement *EvsVerifiedStatement) (*recordEvsMergeClose, error) {
	repo := self.client.Repo(key.repoId)
	payload, err := repo.pushPayload(ctx, head, statement)
	if err != nil {
		return nil, recordEvsRefusal(err)
	}
	keys := newEvsReadKeys(repo)
	pathKey, err := keys.path(ctx, statement.Statement.Push.GetPathEpoch())
	if err != nil {
		return nil, err
	}
	counters, err := newRecordStreamCounters(pathKey)
	if err != nil {
		return nil, err
	}
	for _, change := range payload.Changes {
		if !change.WritesEntry() {
			continue
		}
		entry := &protocol.EvsEntryVersion{}
		if err := proto.Unmarshal(change.EntryVersion, entry); err != nil || entry.GetKind() != uint32(protocol.EvsEntryKind_EVS_ENTRY_FILE) {
			continue
		}
		n, prefix, ok, err := counters.fileCounter(change.TokenPath, self.settings.StreamLevelCount)
		if err != nil {
			return nil, err
		}
		if !ok || prefix != recordBodyPathPrefix || n != recordEvsMergeCloseCounter {
			continue
		}
		content, err := self.streamFile(ctx, keys, self.client.newBlobBudget(), head, statement, change, entry)
		if errors.Is(err, ErrEvsErased) {
			return nil, nil
		}
		if err != nil {
			return nil, recordEvsRefusal(err)
		}
		defer content.Close()
		if recordEvsMergeCloseByteCount < content.Size() {
			return nil, nil
		}
		closeBytes, err := RecordStreamBytes(content)
		if err != nil {
			return nil, err
		}
		closing := &recordEvsMergeClose{}
		if err := json.Unmarshal(closeBytes, closing); err != nil || closing.Version != recordEvsMergeVersion {
			return nil, nil
		}
		return closing, nil
	}
	return nil, nil
}

// The start of a repo's merge files' names, and of one migration's.
func recordEvsMergePrefix(repoId Id, migrationId *Id) string {
	prefix := recordEvsMergeDirectory + hex.EncodeToString(repoId[:]) + "."
	if migrationId != nil {
		prefix += hex.EncodeToString(migrationId[:]) + "."
	}
	return prefix
}

// An id as a merge file's name holds it.
func recordEvsMergeId(text string) (Id, bool) {
	idBytes, err := hex.DecodeString(text)
	if err != nil {
		return Id{}, false
	}
	id, err := IdFromBytes(idBytes)
	return id, err == nil
}

// The waiting deposits of a repo, of one migration where it is given, by migration and then version.
func (self *RecordEvsStreams) mergeFiles(repoId Id, migrationId *Id) ([]*recordEvsMergeFile, error) {
	entries, err := self.store.List(recordEvsMergePrefix(repoId, migrationId))
	if err != nil {
		return nil, err
	}
	files := []*recordEvsMergeFile{}
	for _, entry := range entries {
		// migration, version, deposit and push; a stream's own file has fewer parts
		parts := strings.Split(strings.TrimPrefix(entry.Name, recordEvsMergePrefix(repoId, nil)), ".")
		if len(parts) != 4 {
			continue
		}
		fileMigrationId, ok1 := recordEvsMergeId(parts[0])
		version, err := strconv.ParseUint(parts[1], 10, 64)
		depositId, ok2 := recordEvsMergeId(parts[2])
		pushId, ok3 := recordEvsMergeId(parts[3])
		if !ok1 || !ok2 || !ok3 || err != nil || version == 0 {
			continue
		}
		files = append(files, &recordEvsMergeFile{name: entry.Name, migrationId: fileMigrationId, version: version, depositId: depositId, pushId: pushId})
	}
	slices.SortFunc(files, func(a *recordEvsMergeFile, b *recordEvsMergeFile) int { return strings.Compare(a.name, b.name) })
	return files, nil
}

// Writes a merge file whole, or not at all.
func (self *RecordEvsStreams) writeMergeFile(name string, write func(writer io.Writer) error) error {
	writer, err := self.store.Create(name)
	if err != nil {
		return err
	}
	defer writer.Close()
	if err := write(writer); err != nil {
		return err
	}
	return writer.Commit()
}

// A waiting deposit whole, its batch in a blob the caller closes. Its file is closed again, so a visit may consume it.
func (self *RecordEvsStreams) readMergeDeposit(budget *BlobBudget, file *recordEvsMergeFile) (*recordEvsMergeDeposit, *Blob, error) {
	header, reader, err := self.openMergeDeposit(file)
	if err != nil {
		return nil, nil, err
	}
	defer reader.Close()
	batch, err := CopyToBlob(self.store, budget, reader, EvsFileMaxByteCount)
	if err != nil {
		return nil, nil, self.dropMergeDeposit(file, err)
	}
	return header, batch, nil
}

// Opens a waiting deposit at its batch, its header read. The caller closes the reader. ErrSidecarStoreAbsent for one
// that was consumed.
func (self *RecordEvsStreams) openMergeDeposit(file *recordEvsMergeFile) (*recordEvsMergeDeposit, io.ReadCloser, error) {
	reader, err := self.store.Open(file.name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, nil, err
	}
	if err != nil {
		return nil, nil, self.dropMergeDeposit(file, err)
	}
	header, err := func() (*recordEvsMergeDeposit, error) {
		var size [4]byte
		if _, err := io.ReadFull(reader, size[:]); err != nil {
			return nil, err
		}
		if recordEvsMergeHeaderByteCount < binary.BigEndian.Uint32(size[:]) {
			return nil, fmt.Errorf("a header of %d bytes", binary.BigEndian.Uint32(size[:]))
		}
		headerBytes := make([]byte, binary.BigEndian.Uint32(size[:]))
		if _, err := io.ReadFull(reader, headerBytes); err != nil {
			return nil, err
		}
		header := &recordEvsMergeDeposit{}
		if err := json.Unmarshal(headerBytes, header); err != nil {
			return nil, err
		}
		if header.Version != recordEvsMergeVersion || header.PushId != file.pushId || header.DepositId != file.depositId {
			return nil, errors.New("a header of another deposit")
		}
		return header, nil
	}()
	if err != nil {
		reader.Close()
		return nil, nil, self.dropMergeDeposit(file, err)
	}
	return header, reader, nil
}

// Takes a deposit that doesn't read away, and fails the read: what follows it would close the stream without its
// entries, and the next run reads them in the source again.
func (self *RecordEvsStreams) dropMergeDeposit(file *recordEvsMergeFile, cause error) error {
	if err := self.store.Remove(file.name); err != nil {
		return errors.Join(cause, err)
	}
	return fmt.Errorf("%w: a waiting merge deposit that doesn't read: %w", ErrSidecarStoreFailed, cause)
}

// The content of the file change creates in statement's push, rebuilt into a blob within budget; keys are the repo's.
func (self *RecordEvsStreams) streamFile(
	ctx context.Context, keys *evsReadKeys, budget *BlobBudget, head *EvsVerifiedHead, statement *EvsVerifiedStatement,
	change *EvsCheckedChange, entry *protocol.EvsEntryVersion,
) (*Blob, error) {
	result := &evsReadResult{refId: head.RefId, head: head, keys: keys, objects: newEvsReadObjectsWithin(self.client, budget)}
	defer result.objects.close()
	verified := &EvsVerifiedPath{TokenPath: change.TokenPath, EntryBytes: change.EntryVersion, Entry: entry, Statement: statement.Statement, CommitVersion: statement.Version}
	blob, _, _, err := self.client.Repo(head.RepoId).reconstructContent(ctx, result, verified, nil)
	return blob, err
}

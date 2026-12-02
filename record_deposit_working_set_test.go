//go:build !js

// A depositor's batch as a view (owner decision 815; R-EVS-14): recordDepositBatchOf writes the bytes proto.Marshal
// writes for a RecordDepositBatch of the entries' deposits, a body in memory or in its journal-body file alike; and a
// session_blob of 6 MiB deposited to its member's vault goes as a batch carrying its body as a blob read back from its
// file, parsed and checked as an ingester streams it, and kept by the spool a chunk at a time, the heap growing under
// the iOS working set, where the code before read the body whole and held the batch whole three times over. The js
// leg opens no files and runs no child, so these stay off it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// testRecordVaultAuth's writer as a device that deposits to its member's vault rather than writing a stream there.
type testRecordDepositorAuth struct {
	*testRecordVaultAuth
}

func (self *testRecordDepositorAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	if _, err := self.testRecordVaultAuth.At(pin); err != nil {
		return nil, err
	}
	return self, nil
}

func (self *testRecordDepositorAuth) AtPosition(version uint64) (RecordAuthView, error) {
	if _, err := self.testRecordVaultAuth.AtPosition(version); err != nil {
		return nil, err
	}
	return self, nil
}

func (self *testRecordDepositorAuth) Consented(repoId Id, sidecarId Id) bool {
	return false
}

func (self *testRecordDepositorAuth) Writes(repoId Id, sidecarId Id) bool {
	return false
}

func (self *testRecordDepositorAuth) Deposits(repoId Id, sidecarId Id) bool {
	return repoId == self.logId && sidecarId == self.writerId
}

// A depositor's evs, read through as a binding reads a deposit to seal it: each batch parsed as an ingester parses
// one, each entry's body checked as it streams by under its key and salt, and the batch's size and SHA-256 kept;
// nothing of it is held.
type testRecordDepositSink struct {
	*testRecordBodySink
	depositByteCount int
	deposits         []*testRecordDepositSunk
}

// What one committed deposit carried.
type testRecordDepositSunk struct {
	byteCount int64
	sha256    []byte
	openings  []*testRecordBodyOpening
	checks    []error
}

func (self *testRecordDepositSink) Deposit(ctx context.Context, repoId Id, deposit *RecordStreamDeposit) (*RecordStreamCommit, error) {
	entries, err := RecordDepositBatchParse(deposit.Batch, self.depositByteCount)
	if err != nil {
		return nil, err
	}
	sunk := &testRecordDepositSunk{byteCount: deposit.Batch.Size()}
	for _, entry := range entries {
		header, _, err := recordSignedHeader(entry.Signed)
		if err != nil {
			return nil, err
		}
		sunk.openings = append(sunk.openings, &testRecordBodyOpening{header: header, key: bytes.Clone(entry.Key), salt: bytes.Clone(entry.Salt)})
		sunk.checks = append(sunk.checks, recordOpenCheck(header, entry.SealedBody, entry.Key, entry.Salt))
	}
	if sunk.sha256, err = recordSourceSha256(deposit.Batch); err != nil {
		return nil, err
	}
	self.deposits = append(self.deposits, sunk)
	return &RecordStreamCommit{Version: uint64(len(self.deposits)), TimeMillis: 1762387200000}, nil
}

// A record store and a spool on one unlocked, enrolled disk instance, so what each keeps, and each blob's chunks past
// its budget, is on disk.
func testRecordDepositDisk(t *testing.T) (SidecarStore, *Spool) {
	t.Helper()
	backend, err := NewSidecarOsBackend(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	instance := newInstanceOn(t, backend, newFakeKeyStore())
	if err := instance.Unlock(nil); err != nil {
		t.Fatal(err)
	}
	enrollTestNetwork(t, instance, testNetworkId)
	spool, err := NewSpool(instance.Store(&testNetworkId), defaultSidecarIngestSettings())
	if err != nil {
		t.Fatal(err)
	}
	return storeOf(t, instance, testNetworkId, evsComponentName), spool
}

// body_commitment over salt and source, read a chunk at a time.
func testRecordCommitmentOf(t *testing.T, salt []byte, source BlobSource) []byte {
	t.Helper()
	digest := sha256.New()
	digest.Write([]byte(recordBodyCommitmentDomain))
	digest.Write(salt)
	reader := NewBlobReader(source)
	defer reader.Close()
	if _, err := io.Copy(digest, reader); err != nil {
		t.Fatal(err)
	}
	return digest.Sum(nil)
}

// The session_blob of content testRecordBodyDraft makes, as the writer stores it, a view around content.
func testRecordBodyStored(t *testing.T, content BlobSource) BlobSource {
	t.Helper()
	prefix, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.SessionBlobBody{
		PartSha256: bytes.Repeat([]byte{0x70}, 32), Index: 0, Count: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	prefix = protowire.AppendTag(prefix, recordSessionBlobContentField, protowire.BytesType)
	prefix = protowire.AppendVarint(prefix, uint64(content.Size()))
	return BlobConcat(BlobOf(prefix), content)
}

// A batch of sealed entries, one with its sealed body in memory, one in its journal-body file and one in memory again,
// is the bytes proto.Marshal writes for their deposits, and its release wipes the keys and salts its framing held.
func TestRecordDepositBatchOfIsTheMarshaledBatch(t *testing.T) {
	store := evsTestDiskStore(t)
	entries := []*RecordSealedEntry{}
	for index, byteCount := range []int{100, 2*1024*1024 + 7, 0} {
		sealedBody := bytes.Repeat([]byte{byte(0x30 + index)}, recordSealedBodyMinByteCount+byteCount)
		entry := &RecordSealedEntry{
			Signed:     bytes.Repeat([]byte{byte(0x40 + index)}, 90+index),
			SealedBody: sealedBody,
			Key:        bytes.Repeat([]byte{byte(0x50 + index)}, RecordKeyByteCount),
			Salt:       bytes.Repeat([]byte{byte(0x60 + index)}, RecordSaltByteCount),
			Version:    uint32(1 + 2*index),
		}
		entries = append(entries, entry)
	}
	want, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.RecordDepositBatch{
		Entries: []*protocol.RecordDeposit{entries[0].Deposit(), entries[1].Deposit(), entries[2].Deposit()},
	})
	if err != nil {
		t.Fatal(err)
	}
	// where the first entry's deposit ends in the batch
	first, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.RecordDepositBatch{
		Entries: []*protocol.RecordDeposit{entries[0].Deposit()},
	})
	if err != nil {
		t.Fatal(err)
	}
	// the second entry's sealed body in its own file, as a journaled one past 1 MiB is
	writer, err := store.Create("journal-body-test")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write(entries[1].SealedBody); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	bodySha256, err := recordSourceSha256(BlobOf(entries[1].SealedBody))
	if err != nil {
		t.Fatal(err)
	}
	entries[1].bodyFile = &recordBodyFile{name: "journal-body-test", byteCount: int64(len(entries[1].SealedBody)), sha256: bodySha256}
	entries[1].SealedBody = nil

	batch, release, err := recordDepositBatchOf(store, NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount), entries)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RecordStreamBytes(batch)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the batch view's %d bytes are not the %d proto.Marshal writes", len(got), len(want))
	}
	parsed, err := RecordDepositBatchParse(BlobOf(got), len(got))
	if err != nil || len(parsed) != 3 || !bytes.Equal(parsed[1].Key, entries[1].Key) {
		t.Fatalf("the batch parses to %d entries: %v", len(parsed), err)
	}
	release()
	// the first entry's framing, in memory, read again: its key and salt are gone
	wiped, err := RecordStreamBytes(BlobSection(batch, 0, int64(len(first))))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(wiped, entries[0].Key) || bytes.Contains(wiped, entries[0].Salt) {
		t.Error("a key or salt outlived the release in the batch's framing")
	}
}

// A session_blob of 6 MiB from a source on disk, appended by a device that deposits to its member's vault: the
// deposit's batch carries the entry whole, its sealed body a blob read back from its journal-body file, which the
// sink parses from its framing and checks as it streams by; the keeper's spool keeps that batch a chunk at a time,
// and what it kept hashes as the batch did. The body commits to the session_blob around the content, and its
// journal-body file goes once the deposit commits. The heap grows under the iOS working set.
func TestRecordDepositorStreamsALargeSessionBodyAndKeepsIt(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const contentByteCount = 6 * 1024 * 1024
	world := newTestRecordBodyWorld()
	store, spool := testRecordDepositDisk(t)
	content := testRecordBodyContent(t, store, contentByteCount)
	settings := defaultSidecarRecordSettings()
	sink := &testRecordDepositSink{testRecordBodySink: world.streams, depositByteCount: settings.DepositByteCount}
	auth := &testRecordDepositorAuth{testRecordVaultAuth: world.auth}
	record := world.recordWith(t, store, func(args *SidecarRecordArgs) {
		args.Streams = sink
		args.Auth = func() RecordAuthView { return auth }
		args.Settings = settings
	})
	record.writer.setDepositKeeper(func(logId Id, commit *RecordStreamCommit, batch BlobSource) error {
		return spool.Keep(logId, commit.Version, batch)
	})
	var appendErr, flushErr error
	growth := evsHeapGrowthWhile(t, func() {
		if _, appendErr = record.Writer().Append(testRecordBodyDraft(content)); appendErr != nil {
			return
		}
		flushErr = record.Flush(t.Context())
	})
	t.Logf("a session_blob of %d bytes deposited and kept: the heap grew %d bytes", contentByteCount, growth)
	if appendErr != nil || flushErr != nil {
		t.Fatalf("append %v, deposit %v", appendErr, flushErr)
	}
	if len(sink.deposits) != 1 || len(sink.deposits[0].openings) != 1 || sink.deposits[0].checks[0] != nil {
		t.Fatalf("%d deposits, not one carrying the session_blob whole and checked", len(sink.deposits))
	}
	sunk := sink.deposits[0]
	if sunk.byteCount <= int64(contentByteCount) || len(world.streams.pushes) != 0 {
		t.Fatalf("a batch of %d bytes, beside %d pushes", sunk.byteCount, len(world.streams.pushes))
	}
	opening := sunk.openings[0]
	stored := testRecordBodyStored(t, content)
	if !bytes.Equal(testRecordCommitmentOf(t, opening.salt, stored), opening.header.Header.GetBodyCommitment()) {
		t.Error("the deposited entry commits to other bytes than the session_blob around its content")
	}
	kept := 0
	err := spool.Kept(world.auth.logId, func(version uint64, deposit BlobSource) error {
		keptSha256, err := recordSourceSha256(deposit)
		if err != nil {
			return err
		}
		if version != 1 || deposit.Size() != sunk.byteCount || !bytes.Equal(keptSha256, sunk.sha256) {
			t.Errorf("the spool kept %d bytes at version %d, not the batch that went", deposit.Size(), version)
		}
		kept += 1
		return nil
	})
	if err != nil || kept != 1 {
		t.Fatalf("the spool kept %d deposits: %v", kept, err)
	}
	testRecordBodyFilesGone(t, store, recordJournalBodyDirectory)
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the depositor grew the heap %d bytes", growth)
	}
}

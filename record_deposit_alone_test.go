//go:build !js

// record_deposit.go's framing parse of a batch past its bound, one entry alone, record_seal.go's recordOpenCheck, and
// the write that takes such an entry, record_slot.go's (owner decision 815): the framing parse reads what the whole
// parse reads of every batch, byte for byte, and refuses what it refuses, over a batch cut at each byte, each byte
// changed, and batches built to reach each rule; the streaming check passes and refuses as RecordOpen does, and the
// streaming re-slot writes what recordEntryReslot and recordEntrySplitApart write; a batch of one 24 MiB entry, in a
// sealed store on disk, is parsed and consumed as an erasure's scan and an ingester's steps read it, and goes through
// an ingest and its write, the heap growing under the iOS working set (R-EVS-14) both times; and the entry's file
// outlives its writer, a refusal and a restart. The js leg opens no files and runs no child, so these stay off it.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding"
	"errors"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Fails t unless batch parses past its bound, from its framing, to what it parses to within it, read whole: the same
// one entry byte for byte, or a refusal from both. Where the whole parse takes other than one entry, the framing parse
// refuses, as a batch past its bound holds one entry alone.
func testRecordDepositPathsAgree(t *testing.T, batch []byte) {
	t.Helper()
	whole, wholeErr := RecordDepositBatchParse(bytes.NewReader(batch), len(batch))
	framed, framedErr := RecordDepositBatchParse(bytes.NewReader(batch), len(batch)-1)
	if framedErr != nil && !errors.Is(framedErr, ErrRecordDepositInvalid) {
		t.Fatalf("the framing parse of %x failed as no refusal: %v", batch, framedErr)
	}
	if wholeErr != nil || len(whole) != 1 {
		if framedErr == nil {
			t.Fatalf("the framing parse took %x, which the whole parse read as %d entries: %v", batch, len(whole), wholeErr)
		}
		return
	}
	if framedErr != nil {
		t.Fatalf("the framing parse refused %x, which the whole parse took: %v", batch, framedErr)
	}
	if len(framed) != 1 {
		t.Fatalf("the framing parse read %x as %d entries", batch, len(framed))
	}
	bytesOf := func(source BlobSource) []byte {
		read, err := RecordStreamBytes(source)
		if err != nil {
			t.Fatal(err)
		}
		return read
	}
	if !bytes.Equal(framed[0].Signed, whole[0].Signed) || !bytes.Equal(framed[0].Key, whole[0].Key) || !bytes.Equal(framed[0].Salt, whole[0].Salt) ||
		!bytes.Equal(bytesOf(framed[0].Entry), bytesOf(whole[0].Entry)) || !bytes.Equal(bytesOf(framed[0].SealedBody), bytesOf(whole[0].SealedBody)) {
		t.Fatalf("the framing parse read %x as another entry", batch)
	}
}

// A deposit of entry with key and salt, and extra fields after them, as protobuf frames one.
func testRecordDepositOf(entry []byte, key []byte, salt []byte, extra ...[]byte) []byte {
	deposit := []byte{}
	if entry != nil {
		deposit = protowire.AppendTag(deposit, recordDepositEntryField, protowire.BytesType)
		deposit = protowire.AppendBytes(deposit, entry)
	}
	deposit = protowire.AppendTag(deposit, recordDepositKeyField, protowire.BytesType)
	deposit = protowire.AppendBytes(deposit, key)
	deposit = protowire.AppendTag(deposit, recordDepositSaltField, protowire.BytesType)
	deposit = protowire.AppendBytes(deposit, salt)
	for _, field := range extra {
		deposit = append(deposit, field...)
	}
	return deposit
}

// A batch of deposits, each its entries field.
func testRecordDepositBatchOf(deposits ...[]byte) []byte {
	batch := []byte{}
	for _, deposit := range deposits {
		batch = protowire.AppendTag(batch, recordDepositBatchEntriesField, protowire.BytesType)
		batch = protowire.AppendBytes(batch, deposit)
	}
	return batch
}

// A varint field of number, and a group of number holding fields, as protobuf frames them.
func testRecordWireVarint(number protowire.Number, value uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(nil, number, protowire.VarintType), value)
}

func testRecordWireGroup(number protowire.Number, fields ...[]byte) []byte {
	group := protowire.AppendTag(nil, number, protowire.StartGroupType)
	for _, field := range fields {
		group = append(group, field...)
	}
	return protowire.AppendTag(group, number, protowire.EndGroupType)
}

// The framing parse against the whole one: a sealed note's batch cut at every byte and with every byte changed, and
// batches built to reach each rule either reads, from field numbers past protobuf's to groups and a field repeated.
func TestRecordDepositBatchParseFramingIsTheWholeParse(t *testing.T) {
	writer := Id(bytes.Repeat([]byte{0x33}, 16))
	logId := Id(bytes.Repeat([]byte{0x44}, 16))
	sealed, err := RecordSeal(testRecordSealEnv(t, writer, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x99}, bridge.SigningSeedByteCount)), nil),
		testRecordNoteArgs(logId, "a note deposited alone"))
	if err != nil {
		t.Fatal(err)
	}
	entry := sealed.EntryBytes(nil, 0)
	key, salt := sealed.Key, sealed.Salt
	valid := testRecordDepositBatchOf(testRecordDepositOf(entry, key, salt))
	if parsed, err := RecordDepositBatchParse(bytes.NewReader(valid), len(valid)-1); err != nil || len(parsed) != 1 {
		t.Fatalf("the framing parse of a valid batch: %d entries, %v", len(parsed), err)
	}

	for n := range len(valid) + 1 {
		testRecordDepositPathsAgree(t, valid[:n])
	}
	for i := range valid {
		for _, value := range []byte{0x00, 0x01, 0x07, 0x7f, 0x80, 0xff, valid[i] ^ 0x01, valid[i] ^ 0x08, valid[i] ^ 0x80} {
			changed := bytes.Clone(valid)
			changed[i] = value
			testRecordDepositPathsAgree(t, changed)
		}
	}

	pastMax := protowire.MaxValidNumber + 1
	slotted := sealed.EntryBytes(nil, 3)
	built := map[string][]byte{
		"two entries":       testRecordDepositBatchOf(testRecordDepositOf(entry, key, salt), testRecordDepositOf(entry, key, salt)),
		"no entry":          testRecordDepositBatchOf(),
		"entries a varint":  append(testRecordWireVarint(recordDepositBatchEntriesField, 5), valid...),
		"an unknown group":  append(testRecordWireGroup(9, testRecordWireVarint(1, 1), testRecordWireGroup(2)), valid...),
		"a number past max": append(bytes.Clone(valid), testRecordWireVarint(pastMax, 1)...),
		"an end group":      append(bytes.Clone(valid), protowire.AppendTag(nil, 9, protowire.EndGroupType)...),
		"a reserved type":   append(bytes.Clone(valid), protowire.AppendTag(nil, 9, protowire.Type(6))...),
		"a deposit's number past max": testRecordDepositBatchOf(testRecordDepositOf(entry, key, salt,
			testRecordWireVarint(pastMax, 1))),
		"a deposit's unknown group": testRecordDepositBatchOf(testRecordDepositOf(entry, key, salt,
			testRecordWireGroup(7, testRecordWireGroup(8, testRecordWireVarint(pastMax, 1))))),
		"an entry's number past max": testRecordDepositBatchOf(testRecordDepositOf(append(bytes.Clone(entry),
			testRecordWireVarint(pastMax, 1)...), key, salt)),
		"an entry's groups": testRecordDepositBatchOf(testRecordDepositOf(append(bytes.Clone(entry),
			testRecordWireGroup(9, testRecordWireGroup(10, testRecordWireGroup(11, testRecordWireVarint(1, 2))))...), key, salt)),
		"an entry's group ended as another": testRecordDepositBatchOf(testRecordDepositOf(append(bytes.Clone(entry),
			append(protowire.AppendTag(nil, 9, protowire.StartGroupType), protowire.AppendTag(nil, 10, protowire.EndGroupType)...)...),
			key, salt)),
		"an entry repeated, the last kept": testRecordDepositBatchOf(testRecordDepositOf([]byte("not an entry"), key, salt,
			protowire.AppendBytes(protowire.AppendTag(nil, recordDepositEntryField, protowire.BytesType), entry))),
		"an entry a varint":       testRecordDepositBatchOf(testRecordDepositOf(nil, key, salt, testRecordWireVarint(recordDepositEntryField, 1))),
		"no entry in the deposit": testRecordDepositBatchOf(testRecordDepositOf(nil, key, salt)),
		"a key of 31 bytes":       testRecordDepositBatchOf(testRecordDepositOf(entry, key[:31], salt)),
		"a salt of 33 bytes":      testRecordDepositBatchOf(testRecordDepositOf(entry, key, append(bytes.Clone(salt), 0))),
		"an entry naming a slot":  testRecordDepositBatchOf(testRecordDepositOf(slotted, key, salt)),
		"a header twice": testRecordDepositBatchOf(testRecordDepositOf(append(bytes.Clone(entry),
			protowire.AppendBytes(protowire.AppendTag(nil, recordEntryHeaderField, protowire.BytesType), sealed.Signed)...), key, salt)),
		"a key index past 32 bits": testRecordDepositBatchOf(testRecordDepositOf(append(bytes.Clone(entry),
			testRecordWireVarint(recordEntryKeyIndexField, 1<<33)...), key, salt)),
		"a body apart and inline": testRecordDepositBatchOf(testRecordDepositOf(append(bytes.Clone(entry),
			testRecordWireVarint(recordEntryBodyApartField, 1)...), key, salt)),
	}
	for name, batch := range built {
		t.Logf("%s: a batch of %d bytes", name, len(batch))
		testRecordDepositPathsAgree(t, batch)
	}
}

// recordOpenCheck against RecordOpen: bodies about a chunk's edges and their tampered copies, each passed or refused
// by both, every refusal ErrRecordBodyInvalid.
func TestRecordOpenCheckIsRecordOpen(t *testing.T) {
	logId := Id(bytes.Repeat([]byte{0x44}, 16))
	entryId := Id(bytes.Repeat([]byte{0x01}, 16))
	otherId := Id(bytes.Repeat([]byte{0x02}, 16))
	key := bytes.Repeat([]byte{0x4b}, RecordKeyByteCount)
	salt := bytes.Repeat([]byte{0x5a}, RecordSaltByteCount)
	nonce := bytes.Repeat([]byte{0x4e}, RecordSealNonceByteCount)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	flipped := func(sealedBody []byte, at int) []byte {
		changed := bytes.Clone(sealedBody)
		changed[at] ^= 0x01
		return changed
	}
	for _, byteCount := range []int{0, 1, 15, 16, 17, 63, 64, 65, 1000, blobChunkByteCount - 1, blobChunkByteCount, blobChunkByteCount + 1, 3*blobChunkByteCount + 7} {
		body := make([]byte, byteCount)
		for i := range body {
			body[i] = byte(i * 7)
		}
		commitment, err := RecordBodyCommitment(salt, body)
		if err != nil {
			t.Fatal(err)
		}
		headerOf := func(entryId Id, commitment []byte) *StoredRecordHeader {
			return &StoredRecordHeader{Header: &protocol.RecordHeader{LogId: logId.Bytes(), EntryId: entryId.Bytes(), BodyCommitment: commitment}}
		}
		header := headerOf(entryId, commitment[:])
		sealedBody := aead.Seal(bytes.Clone(nonce), nonce, body, recordSealAad(logId[:], entryId[:]))
		type check struct {
			header     *StoredRecordHeader
			sealedBody []byte
			key        []byte
			salt       []byte
		}
		checks := map[string]*check{
			"as sealed":                {header, sealedBody, key, salt},
			"a nonce byte changed":     {header, flipped(sealedBody, 0), key, salt},
			"the first byte after":     {header, flipped(sealedBody, RecordSealNonceByteCount), key, salt},
			"a tag byte changed":       {header, flipped(sealedBody, len(sealedBody)-1), key, salt},
			"cut by a byte":            {header, sealedBody[:len(sealedBody)-1], key, salt},
			"cut to the nonce and tag": {header, sealedBody[:RecordSealNonceByteCount+chacha20poly1305.Overhead-1], key, salt},
			"another entry's aad":      {headerOf(otherId, commitment[:]), sealedBody, key, salt},
			"another commitment":       {headerOf(entryId, flipped(commitment[:], 0)), sealedBody, key, salt},
			"another salt":             {header, sealedBody, key, flipped(salt, 0)},
			"another key":              {header, sealedBody, flipped(key, 0), salt},
			"a short key":              {header, sealedBody, key[:31], salt},
			"no header":                {&StoredRecordHeader{}, sealedBody, key, salt},
		}
		if 0 < byteCount {
			checks["the last ciphertext byte changed"] = &check{
				header: header, sealedBody: flipped(sealedBody, len(sealedBody)-chacha20poly1305.Overhead-1), key: key, salt: salt,
			}
		}
		for name, c := range checks {
			_, openErr := RecordOpen(c.header, c.sealedBody, c.key, c.salt)
			checkErr := recordOpenCheck(c.header, bytes.NewReader(c.sealedBody), c.key, c.salt)
			if (openErr == nil) != (checkErr == nil) || (checkErr != nil && !errors.Is(checkErr, ErrRecordBodyInvalid)) {
				t.Errorf("a body of %d bytes, %s: RecordOpen %v, recordOpenCheck %v", byteCount, name, openErr, checkErr)
			}
			if name == "as sealed" && checkErr != nil {
				t.Errorf("a body of %d bytes as sealed did not pass: %v", byteCount, checkErr)
			}
		}
	}
}

// A batch of one entry far past its bound, in a sealed store on disk, parsed from its framing and consumed as its
// readers consume one: an erasure's scan reading its header, an ingester verifying that header and checking the body
// as it streams by (steps 2 and 4), and the entry read through as a push's copy reads it. The heap grows under the
// iOS working set, where reading the batch whole would hold it several times over.
func TestRecordDepositBatchParseStreamsAnEntryAlone(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	const textByteCount = 24 * 1024 * 1024
	store := evsTestDiskStore(t)
	writer := Id(bytes.Repeat([]byte{0x33}, 16))
	logId := Id(bytes.Repeat([]byte{0x44}, 16))
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x99}, bridge.SigningSeedByteCount))
	publicKey := testIdentityPublicKey(privateKey)
	var batch *Blob
	var entryDigest [sha256.Size]byte
	var entryByteCount int64
	func() {
		env := &RecordSealEnv{Chain: NewRecordChainStore(store, writer), Sign: testRecordSigner(writer, privateKey)}
		sealed, err := RecordSeal(env, testRecordNoteArgs(logId, strings.Repeat("a long note ", textByteCount/12)))
		if err != nil {
			t.Fatal(err)
		}
		deposit := sealed.Deposit()
		entryDigest = sha256.Sum256(deposit.GetEntry())
		entryByteCount = int64(len(deposit.GetEntry()))
		batchBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.RecordDepositBatch{Entries: []*protocol.RecordDeposit{deposit}})
		if err != nil {
			t.Fatal(err)
		}
		batch, err = CopyToBlob(store, nil, bytes.NewReader(batchBytes), -1)
		if err != nil {
			t.Fatal(err)
		}
	}()
	defer batch.Close()
	byteCount := DefaultSidecarSettings().Record.DepositByteCount
	if batch.Size() <= int64(byteCount) {
		t.Fatalf("a batch of %d bytes is within its bound of %d", batch.Size(), byteCount)
	}

	var parseErr, headerErr, verifyErr, openErr, readErr error
	var parsed int
	var entrySize int64
	var readDigest [sha256.Size]byte
	growth := evsHeapGrowthWhile(t, func() {
		entries, err := RecordDepositBatchParse(batch, byteCount)
		parsed = len(entries)
		if err != nil || parsed != 1 {
			parseErr = err
			return
		}
		entry := entries[0]
		entrySize = entry.Entry.Size()
		// an erasure's scan reads the header alone
		header, signed, err := recordSignedHeader(entry.Signed)
		if err != nil {
			headerErr = err
			return
		}
		// an ingester's steps 2 and 4
		verifyErr = bridge.VerifySigned(signed, RecordEntryPurpose, bridge.SignedType_SIGNED_RECORD_HEADER, bridge.SignedKeyAlgSigning, publicKey)
		openErr = recordOpenCheck(header, entry.SealedBody, entry.Key, entry.Salt)
		// the entry read through
		digest := sha256.New()
		reader := NewBlobReader(entry.Entry)
		_, readErr = io.Copy(digest, reader)
		reader.Close()
		digest.Sum(readDigest[:0])
	})
	t.Logf("a deposit of one %d-byte entry parsed from its framing, its header verified, its body checked and its entry read through: the heap grew %d bytes",
		entryByteCount, growth)
	if parseErr != nil || parsed != 1 || headerErr != nil || verifyErr != nil || openErr != nil || readErr != nil {
		t.Fatalf("%d entries: parse %v, header %v, signature %v, body %v, read %v", parsed, parseErr, headerErr, verifyErr, openErr, readErr)
	}
	if entrySize != entryByteCount || readDigest != entryDigest {
		t.Fatalf("the entry read as %d bytes, not the %d deposited", entrySize, entryByteCount)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the deposit's parse and its readers grew the heap %d bytes", growth)
	}
}

// recordEntryReslotSource against recordEntryReslot and recordEntrySplitApart, over a sealed entry, the same with
// unknown fields and groups, with an explicit key_index of 0, an empty key_slot_id or a slot already, and with a
// header twice or none: the same entry and body, byte for byte, or a refusal from both.
func TestRecordEntryReslotSourceIsTheWholeReslot(t *testing.T) {
	writer := Id(bytes.Repeat([]byte{0x33}, 16))
	logId := Id(bytes.Repeat([]byte{0x44}, 16))
	sealed, err := RecordSeal(testRecordSealEnv(t, writer, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x99}, bridge.SigningSeedByteCount)), nil),
		testRecordNoteArgs(logId, "a note to re-slot"))
	if err != nil {
		t.Fatal(err)
	}
	entry := sealed.EntryBytes(nil, 0)
	store := testRecordStore(t)
	slotId := Id(bytes.Repeat([]byte{0x5a}, 16))
	entries := map[string][]byte{
		"as sealed":          entry,
		"unknown fields":     append(append(bytes.Clone(entry), testRecordWireVarint(9, 3)...), testRecordWireGroup(10, testRecordWireVarint(1, 2))...),
		"a key index of 0":   append(bytes.Clone(entry), testRecordWireVarint(recordEntryKeyIndexField, 0)...),
		"an empty key slot":  append(bytes.Clone(entry), protowire.AppendBytes(protowire.AppendTag(nil, recordEntryKeySlotIdField, protowire.BytesType), nil)...),
		"a slot already":     sealed.EntryBytes(&slotId, 4),
		"a body apart empty": append(protowire.AppendBytes(protowire.AppendTag(nil, recordEntryHeaderField, protowire.BytesType), sealed.Signed), testRecordWireVarint(recordEntryBodyApartField, 1)...),
		"a header twice": append(bytes.Clone(entry),
			protowire.AppendBytes(protowire.AppendTag(nil, recordEntryHeaderField, protowire.BytesType), sealed.Signed)...),
		"no header": testRecordWireVarint(recordEntryVersionField, 1),
	}
	bytesOf := func(source BlobSource) []byte {
		read, err := RecordStreamBytes(source)
		if err != nil {
			t.Fatal(err)
		}
		return read
	}
	for name, entryBytes := range entries {
		for _, keyIndex := range []uint32{0, 5} {
			reslotted, reslotErr := recordEntryReslot(entryBytes, &slotId, keyIndex)
			blob, body, err := recordEntryReslotSource(store, nil, bytes.NewReader(entryBytes), &slotId, keyIndex, false)
			if (reslotErr == nil) != (err == nil) || (err == nil && (!bytes.Equal(bytesOf(blob), reslotted) || body != nil)) {
				t.Errorf("%s at key index %d: re-slotted streaming %v, whole %v", name, keyIndex, err, reslotErr)
			}
			if blob != nil {
				blob.Close()
			}
			apart, apartBody, apartErr := recordEntrySplitApart(entryBytes, &slotId, keyIndex)
			blob, body, err = recordEntryReslotSource(store, nil, bytes.NewReader(entryBytes), &slotId, keyIndex, true)
			if (apartErr == nil) != (err == nil) || (err == nil && (!bytes.Equal(bytesOf(blob), apart) || !bytes.Equal(bytesOf(body), apartBody))) {
				t.Errorf("%s at key index %d: filed apart streaming %v, whole %v", name, keyIndex, err, apartErr)
			}
			if blob != nil {
				blob.Close()
			}
		}
	}
}

// fuzzRecordAuth's one writer, here an ingester, beside a depositor whose deposits it takes.
type testRecordDepositAuth struct {
	*fuzzRecordAuth
	depositorId  Id
	depositorKey []byte
}

func (self *testRecordDepositAuth) At(pin *bridge.AuthPin) (RecordAuthView, error) {
	if _, err := self.fuzzRecordAuth.At(pin); err != nil {
		return nil, err
	}
	return self, nil
}

func (self *testRecordDepositAuth) AtPosition(version uint64) (RecordAuthView, error) {
	if _, err := self.fuzzRecordAuth.AtPosition(version); err != nil {
		return nil, err
	}
	return self, nil
}

func (self *testRecordDepositAuth) IdentityKey(sidecarId Id) []byte {
	if sidecarId == self.depositorId {
		return self.depositorKey
	}
	return self.fuzzRecordAuth.IdentityKey(sidecarId)
}

func (self *testRecordDepositAuth) Deposits(repoId Id, sidecarId Id) bool {
	return repoId == self.logId && sidecarId == self.depositorId
}

// One log's streams for an ingest and its write: a deposit lent from a stored blob until a CONSUME takes it, and each
// push read through as a binding reads it to seal it, each file hashed and none kept; an Append fails with each of
// fails in turn before any commits.
type testRecordSinkStreams struct {
	RecordStreamsUnavailable
	depositorId Id
	deposit     *RecordStreamDepositVersion
	consumed    bool
	fails       []error
	pushes      []*testRecordSunkPush
}

// What a push that committed carried: its slot, and each file's size and SHA-256 by path.
type testRecordSunkPush struct {
	slotId Id
	files  map[string]*testRecordSunkFile
}

type testRecordSunkFile struct {
	byteCount int64
	sha256    [sha256.Size]byte
}

func (self *testRecordSinkStreams) Streams(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	return []*RecordStreamHead{}, nil
}

func (self *testRecordSinkStreams) ReadStream(ctx context.Context, repoId Id, writerSidecarId Id, afterVersion uint64) ([]*RecordStreamVersion, error) {
	return []*RecordStreamVersion{}, nil
}

func (self *testRecordSinkStreams) ReadErasures(ctx context.Context, repoId Id, afterVersion uint64) ([]*RecordStreamErasure, error) {
	return []*RecordStreamErasure{}, nil
}

func (self *testRecordSinkStreams) DepositRefs(ctx context.Context, repoId Id) ([]*RecordStreamHead, error) {
	return []*RecordStreamHead{{SidecarId: self.depositorId, Version: self.deposit.Version}}, nil
}

func (self *testRecordSinkStreams) ReadDeposits(ctx context.Context, repoId Id, depositorSidecarId Id, opens func(deposit *RecordStreamDepositVersion) bool, visit func(deposit *RecordStreamDepositVersion) error) error {
	if self.consumed || depositorSidecarId != self.depositorId {
		return nil
	}
	if opens != nil && !opens(self.deposit) {
		return nil
	}
	return visit(self.deposit)
}

func (self *testRecordSinkStreams) Consume(ctx context.Context, repoId Id, consume *RecordStreamConsume) (*RecordStreamCommit, error) {
	self.consumed = true
	return &RecordStreamCommit{Version: self.deposit.Version + 1, TimeMillis: self.deposit.TimeMillis}, nil
}

func (self *testRecordSinkStreams) Append(ctx context.Context, repoId Id, push *RecordStreamPush) (*RecordStreamCommit, error) {
	if 0 < len(self.fails) {
		err := self.fails[0]
		self.fails = self.fails[1:]
		return nil, err
	}
	sources := map[string]BlobSource{}
	for _, entry := range push.Entries {
		sources[entry.Path] = entry.Entry
	}
	for _, body := range push.Bodies {
		sources[body.Path] = body.Body
	}
	sunk := &testRecordSunkPush{slotId: push.SlotId, files: map[string]*testRecordSunkFile{}}
	for path, source := range sources {
		digest := sha256.New()
		reader := NewBlobReader(source)
		_, err := io.Copy(digest, reader)
		reader.Close()
		if err != nil {
			return nil, err
		}
		file := &testRecordSunkFile{byteCount: source.Size()}
		digest.Sum(file.sha256[:0])
		sunk.files[path] = file
	}
	self.pushes = append(self.pushes, sunk)
	return &RecordStreamCommit{Version: uint64(len(self.pushes)), TimeMillis: self.deposit.TimeMillis}, nil
}

// A depositor's deposit of one note of textByteCount bytes, its chain and batch in a sealed store on disk of their
// own; an ingester's state admitting both; and streams lending the deposit and sinking each push.
type testRecordIngestWorld struct {
	logId       Id
	ingesterId  Id
	ingesterKey ed25519.PrivateKey
	auth        *testRecordDepositAuth
	streams     *testRecordSinkStreams
	// the deposited entry's size, and its SHA-256's state, which a push's re-slotted copy goes on from
	entryByteCount int64
	entryHash      []byte
}

func newTestRecordIngestWorld(t *testing.T, textByteCount int) *testRecordIngestWorld {
	t.Helper()
	pin := &bridge.AuthPin{Version: 7, Chain: bytes.Repeat([]byte{0x07}, 32)}
	ingesterKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x12}, bridge.SigningSeedByteCount))
	depositorId := Id(bytes.Repeat([]byte{0x33}, 16))
	depositorKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x99}, bridge.SigningSeedByteCount))
	world := &testRecordIngestWorld{
		logId:       Id(bytes.Repeat([]byte{0x44}, 16)),
		ingesterId:  Id(bytes.Repeat([]byte{0x11}, 16)),
		ingesterKey: ingesterKey,
	}
	world.auth = &testRecordDepositAuth{
		fuzzRecordAuth: &fuzzRecordAuth{pin: pin, writerId: world.ingesterId, logId: world.logId, publicKey: testIdentityPublicKey(ingesterKey)},
		depositorId:    depositorId,
		depositorKey:   testIdentityPublicKey(depositorKey),
	}
	store := evsTestDiskStore(t)
	var batch *Blob
	func() {
		env := &RecordSealEnv{Chain: NewRecordChainStore(store, depositorId), Sign: testRecordSigner(depositorId, depositorKey)}
		sealed, err := RecordSeal(env, testRecordNoteArgs(world.logId, strings.Repeat("a long note ", textByteCount/12)))
		if err != nil {
			t.Fatal(err)
		}
		deposit := sealed.Deposit()
		hash := sha256.New()
		hash.Write(deposit.GetEntry())
		world.entryHash, err = hash.(encoding.BinaryMarshaler).MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		world.entryByteCount = int64(len(deposit.GetEntry()))
		batchBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(&protocol.RecordDepositBatch{Entries: []*protocol.RecordDeposit{deposit}})
		if err != nil {
			t.Fatal(err)
		}
		batch, err = CopyToBlob(store, nil, bytes.NewReader(batchBytes), -1)
		if err != nil {
			t.Fatal(err)
		}
	}()
	t.Cleanup(func() {
		batch.Close()
	})
	world.streams = &testRecordSinkStreams{
		depositorId: depositorId,
		deposit: &RecordStreamDepositVersion{
			Version: 1, PushId: NewId(), TimeMillis: 1762387200000, AuthPin: pin, DepositId: NewId(), Batch: batch, SlotId: NewId(),
		},
	}
	return world
}

// The ingester's record on store, its streams and state the world's.
func (self *testRecordIngestWorld) record(t *testing.T, store SidecarStore) *SidecarRecord {
	t.Helper()
	record, err := NewSidecarRecord(&SidecarRecordArgs{
		SidecarId:         self.ingesterId,
		IdentityPublicKey: testIdentityPublicKey(self.ingesterKey),
		Store:             store,
		Sign:              testRecordSigner(self.ingesterId, self.ingesterKey),
		Streams:           self.streams,
		Auth:              func() RecordAuthView { return self.auth },
		Settings:          defaultSidecarRecordSettings(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return record
}

// Fails t unless the push that committed at index carried the deposited entry alone, re-slotted to that push's slot at
// the stream's first path, every other byte as deposited.
func (self *testRecordIngestWorld) checkPushed(t *testing.T, index int) {
	t.Helper()
	if len(self.streams.pushes) <= index {
		t.Fatalf("%d pushes committed", len(self.streams.pushes))
	}
	push := self.streams.pushes[index]
	path, err := RecordStreamPath(1)
	if err != nil {
		t.Fatal(err)
	}
	slotField := protowire.AppendBytes(protowire.AppendTag(nil, recordEntryKeySlotIdField, protowire.BytesType), push.slotId[:])
	hash := sha256.New()
	if err := hash.(encoding.BinaryUnmarshaler).UnmarshalBinary(self.entryHash); err != nil {
		t.Fatal(err)
	}
	hash.Write(slotField)
	var want [sha256.Size]byte
	hash.Sum(want[:0])
	file := push.files[path]
	if len(push.files) != 1 || file == nil || file.byteCount != self.entryByteCount+int64(len(slotField)) || file.sha256 != want {
		t.Fatalf("push %d carried %d files, at %s %+v", index, len(push.files), path, file)
	}
}

// A deposit of one 24 MiB entry through an ingest and its write, step 8: copied into a blob, journaled in its own file
// beside the plan, re-slotted a field at a time into the push's blob and read through by the streams, the heap growing
// under the iOS working set. The file goes once the push commits.
func TestRecordIngestWritesAnEntryAloneThroughBlobs(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world := newTestRecordIngestWorld(t, 24*1024*1024)
	store := evsTestDiskStore(t)
	record := world.record(t, store)
	var ingestErr, flushErr error
	growth := evsHeapGrowthWhile(t, func() {
		ingestErr = record.Ingester().Ingest(t.Context(), world.logId)
		if ingestErr == nil {
			flushErr = record.Flush(t.Context())
		}
	})
	t.Logf("a deposit of one %d-byte entry ingested and written: the heap grew %d bytes", world.entryByteCount, growth)
	if ingestErr != nil || flushErr != nil {
		t.Fatalf("the ingest %v, its write %v", ingestErr, flushErr)
	}
	world.checkPushed(t, 0)
	if files, err := store.List(recordIngestedDirectory + "/"); err != nil || len(files) != 0 {
		t.Errorf("%d ingested entry files after the commit: %v", len(files), err)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("the ingest and its write grew the heap %d bytes", growth)
	}
}

// An ingested entry journaled apart outlives its writer: a push whose answer never came leaves the plan and the
// entry's file, which a record started again on the store reads back and sends; a refusal that spends the push id puts
// the entry back to wait, read back from its file once more, and the next plan journals it again and commits it.
func TestRecordIngestedEntryFileOutlivesItsWriter(t *testing.T) {
	world := newTestRecordIngestWorld(t, 2*1024*1024)
	store := evsTestDiskStore(t)
	world.streams.fails = []error{errors.New("no answer came")}
	first := world.record(t, store)
	if err := first.Ingester().Ingest(t.Context(), world.logId); err != nil {
		t.Fatal(err)
	}
	if err := first.Flush(t.Context()); err == nil {
		t.Fatal("a push with no answer flushed")
	}
	if files, err := store.List(recordIngestedDirectory + "/"); err != nil || len(files) != 1 {
		t.Fatalf("%d ingested entry files beside a plan with no answer: %v", len(files), err)
	}
	world.streams.fails = []error{&RecordStreamRefusal{Code: protocol.EvsRefusalCode_EVS_REFUSAL_GATE_CLOSED}}
	again := world.record(t, store)
	if err := again.Flush(t.Context()); err == nil {
		t.Fatal("a refused push flushed")
	}
	if err := again.Flush(t.Context()); err != nil {
		t.Fatal(err)
	}
	world.checkPushed(t, 0)
	if files, err := store.List(recordIngestedDirectory + "/"); err != nil || len(files) != 0 {
		t.Errorf("%d ingested entry files after the commit: %v", len(files), err)
	}
}

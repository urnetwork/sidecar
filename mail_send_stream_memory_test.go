//go:build !sidecar_http && !js && !ios_extension

// Owner decision 815's working set on mail's send side (R-EVS-14; §11's evs working set row: never a whole file over
// 1 MiB in RAM, and at most 4 MiB in the iOS app process): a draft built and sent, a submission sent, an outbox entry
// queued, a forward made and queued, an o/ entry read, verified and removed, a message assembled and signed for SMTP,
// a 100,000-message folder's UIDs, and a send watch over 40,000 or/ records, each well past that bound and each
// growing the heap by less than 4 MiB, sampled exactly in a stopped-world child (evsHeapProbeInChild). Each result is
// checked by SHA-256 or by size against what was made, never held: messages are made at any offset as they are read
// (testMailStreamMessage), blobs past their budget go to a sealed store on disk, and the stores here keep a SHA-256
// of what a write streams in place of its bytes (testMailStreamHashingStore). Mail's stores stand in for evs below the
// mailStore seam: what evs's sealing, upload and read hold is evs's own tests'. NewSidecarOsBackend and the child are
// no js leg's.
//
// A test that hands mail a message's bytes whole, allocated before the call it measures, also runs against the code
// before the change, where it fails: the outbox, the submission, the UIDs and the send watch.

package sidecar

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// A client's sealed store whose blobs and send watch runs go to a sealed store on disk, the rest kept where it was.
type testMailSendSplitStore struct {
	SidecarStore
	disk SidecarStore
}

// Whether name is one the disk takes.
func (self *testMailSendSplitStore) onDisk(name string) bool {
	return strings.HasPrefix(name, blobDirectory) || strings.HasPrefix(name, "sends.")
}

func (self *testMailSendSplitStore) Open(name string) (io.ReadCloser, error) {
	if self.onDisk(name) {
		return self.disk.Open(name)
	}
	return self.SidecarStore.Open(name)
}

func (self *testMailSendSplitStore) Create(name string) (SidecarStoreWriter, error) {
	if self.onDisk(name) {
		return self.disk.Create(name)
	}
	return self.SidecarStore.Create(name)
}

func (self *testMailSendSplitStore) Remove(name string) error {
	if self.onDisk(name) {
		return self.disk.Remove(name)
	}
	return self.SidecarStore.Remove(name)
}

// Same-network deposits that keep each body's size and SHA-256, read forward, in place of its bytes.
type testMailSendHashingDeposits struct {
	stateLock sync.Mutex
	sums      []*testMailStreamSum
}

func (self *testMailSendHashingDeposits) Deposit(ctx context.Context, args *EvsDepositArgs) (*EvsDepositResult, error) {
	hash := sha256.New()
	read, err := io.Copy(hash, args.Body)
	if err != nil {
		return nil, err
	}
	if read != args.Size {
		return nil, fmt.Errorf("a body of %d bytes, not %d", read, args.Size)
	}
	sum := &testMailStreamSum{size: read}
	hash.Sum(sum.sha256[:0])
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.sums = append(self.sums, sum)
	return &EvsDepositResult{EntryId: NewEvsRandomToken(), Version: uint64(len(self.sums))}, nil
}

// The send world's parts with the mailbox's store and the deposits replaced.
type testMailSendStreamParts struct {
	*mailSendTestParts
	mailbox  mailStore
	deposits *testMailSendHashingDeposits
}

func (self *testMailSendStreamParts) store(repoId Id) mailStore {
	return self.mailbox
}

func (self *testMailSendStreamParts) depositRepo(repoId Id) mailSendDepositRepo {
	return self.deposits
}

// The send world over a split store, its mailbox hashing what a write streams and its deposits hashed: the hashing
// mailbox and deposits.
func newTestMailSendStreamWorld(t *testing.T) (*mailClientTestWorld, *testMailStreamHashingStore, *testMailSendHashingDeposits) {
	t.Helper()
	world, parts, _ := newMailSendTestWorld(t)
	mailbox := &testMailStreamHashingStore{mailTestStore: world.ingest.store, sums: map[string]*testMailStreamSum{}}
	deposits := &testMailSendHashingDeposits{}
	world.client.stateLock.Lock()
	world.client.store = &testMailSendSplitStore{SidecarStore: world.client.store, disk: testMailStreamSealedStore(t)}
	world.client.partsOverride = &testMailSendStreamParts{mailSendTestParts: parts, mailbox: mailbox, deposits: deposits}
	world.client.stateLock.Unlock()
	return world, mailbox, deposits
}

// The largest sum a write streamed to mailbox, nil for none.
func testMailSendLargestSum(mailbox *testMailStreamHashingStore) *testMailStreamSum {
	mailbox.sumLock.Lock()
	defer mailbox.sumLock.Unlock()
	var largest *testMailStreamSum
	for _, sum := range mailbox.sums {
		if largest == nil || largest.size < sum.size {
			largest = sum
		}
	}
	return largest
}

// A message whole, as a caller hands it over.
func testMailSendWhole(t *testing.T, message BlobSource) []byte {
	t.Helper()
	content := make([]byte, message.Size())
	if read, err := message.ReadAt(content, 0); read != len(content) {
		t.Fatal(err)
	}
	return content
}

// Item 3, the outbox: a 40 MiB message queued at o/ is signed over its hash and written as its length and Signed ahead
// of the message in place: o/ is that prefix and the message, and the heap grows by less than the working set.
func TestMailOutboxQueueWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	ctx := context.Background()
	content := testMailSendWhole(t, newTestMailStreamMessage(testMailStreamByteCount))
	store := &testMailStreamHashingStore{mailTestStore: newMailTestStore(), sums: map[string]*testMailStreamSum{}}
	outbox := newTestMailOutbox(t, store, newTestMailOutboxSigner(NewId()), testMailOutboxStanding(AbuseStandingStandard, true))
	effectKey := testMailOutboxEffectKey()
	args := testMailOutboxQueueArgs(effectKey, content)

	var queued *MailOutboxQueued
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		queued, err = outbox.Queue(ctx, args)
	})
	runtime.KeepAlive(content)
	t.Logf("queueing a %d MiB message grew the heap by %d bytes", testMailStreamByteCount>>20, growth)
	if err != nil || !queued.Created {
		t.Fatalf("the queue %+v: %v", queued, err)
	}
	path, _ := MailOutboxPath(effectKey)
	sum := store.sum(path)
	if sum == nil {
		t.Fatal("o/ was not written from a Source")
	}
	prefixByteCount := sum.size - int64(len(content))
	if prefixByteCount <= mailOutboxLengthByteCount || int64(len(sum.head)) < prefixByteCount {
		t.Fatalf("o/ is %d bytes over a %d byte message", sum.size, len(content))
	}
	if want := testMailStreamSha256(t, BlobConcat(bytes.NewReader(sum.head[:prefixByteCount]), bytes.NewReader(content))); sum.sha256 != want {
		t.Error("o/ is not the length, the Signed and the message")
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("queueing a %d byte message grew the heap by %d bytes", len(content), growth)
	}
}

// Item 3, the send: a draft of TextMaxByteCount's 8 MiB, every character two bytes that quoted-printable writes as
// six, is built into a blob, kept as the sent copy and deposited to a member, each reading the blob at offsets: the
// copy and the deposit are 24 MiB and more, and the heap grows by less than the working set.
func TestMailSendDraftWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world, mailbox, deposits := newTestMailSendStreamWorld(t)
	ctx := context.Background()
	args := &MailSendArgs{From: testMailSendFrom, To: []string{testMailIngestRecipient}, Subject: "Large", Text: strings.Repeat("é", 4*1024*1024)}

	var result *MailSendResult
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		result, err = world.client.Send(ctx, args)
	})
	runtime.KeepAlive(args)
	t.Logf("sending an %d MiB draft grew the heap by %d bytes", len(args.Text)>>20, growth)
	if err != nil || len(result.Recipients) != 1 || result.Recipients[0].Outcome != MailSendDelivered || !result.SentCopy {
		t.Fatalf("the send %+v: %v", result, err)
	}
	copied := testMailSendLargestSum(mailbox)
	if copied == nil || copied.size < 3*int64(len(args.Text)) || !bytes.Contains(copied.head, []byte("Subject: Large\r\n")) {
		t.Fatalf("the sent copy: %+v", copied)
	}
	if len(deposits.sums) != 1 || deposits.sums[0].size <= copied.size {
		t.Fatalf("the deposit: %d of them", len(deposits.sums))
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("sending an %d byte draft grew the heap by %d bytes", len(args.Text), growth)
	}
}

// Item 11's SMTP DATA, its send: a 40 MiB submission to a member is kept as the sent copy and deposited, each read
// from the message the client wrote at offsets, no copy of it made: the copy is the message, and the heap grows by
// less than the working set.
func TestMailSubmitWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world, mailbox, deposits := newTestMailSendStreamWorld(t)
	ctx := context.Background()
	message := newTestMailStreamMessage(testMailStreamByteCount)
	message.header = []byte("From: " + testMailSendFrom + "\r\nTo: " + testMailIngestRecipient + "\r\nSubject: Large\r\n" +
		"Message-ID: <large@acme.root.example>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
	content := testMailSendWhole(t, message)
	args := &MailSubmitArgs{Message: content, Recipients: []string{testMailIngestRecipient}}

	var result *MailSendResult
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		result, err = world.client.SubmitMessage(ctx, args)
	})
	runtime.KeepAlive(content)
	t.Logf("submitting a %d MiB message grew the heap by %d bytes", testMailStreamByteCount>>20, growth)
	if err != nil || len(result.Recipients) != 1 || result.Recipients[0].Outcome != MailSendDelivered {
		t.Fatalf("the submission %+v: %v", result, err)
	}
	copied := testMailSendLargestSum(mailbox)
	if copied == nil || copied.sha256 != sha256.Sum256(content) {
		t.Fatal("the sent copy is not the message submitted")
	}
	if len(deposits.sums) != 1 || deposits.sums[0].size <= int64(len(content)) {
		t.Fatalf("the deposit: %d of them", len(deposits.sums))
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("submitting a %d byte message grew the heap by %d bytes", len(content), growth)
	}
}

// Item 4: a 40 MiB message to an opted-in burner is forwarded from the blob it is read into, its header rebuilt in
// memory and its body read on through BURNER's rules into the forward's blob, which the outbox queues from: o/ holds
// the forward, the original's body whole, and the heap grows by less than the working set.
func TestMailForwardWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world, label := newTestMailForwardWorld(t)
	ctx := context.Background()
	burner := "shop@" + label + ".acme.root.example"
	small := testMailForwardIngested(t, world, burner, "Store <store@shop.example>", 10, protocol.DmarcVerdict_DMARC_PASS, "")
	message := newTestMailStreamMessage(testMailStreamByteCount)
	message.header = []byte("From: Store <store@shop.example>\r\nTo: " + burner + "\r\nSubject: Your receipt\r\n" +
		"Message-ID: <r1@shop.example>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n")
	hashing := &testMailStreamHashingStore{mailTestStore: world.ingest.store, sums: map[string]*testMailStreamSum{}}
	mailbox := &testMailStreamStore{mailStore: hashing, path: MailMessagePath(small.Month, small.Id), message: message, sealed: testMailStreamSealedStore(t)}
	world.client.stateLock.Lock()
	parts := world.client.partsOverride.(*testMailBurnerReplyParts)
	world.client.partsOverride = &testMailSendForwardParts{testMailBurnerReplyParts: parts, mailbox: mailbox}
	world.client.store = &testMailSendSplitStore{SidecarStore: world.client.store, disk: mailbox.sealed}
	world.client.stateLock.Unlock()

	var decision mailForwardDecision
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		decision, err = world.client.considerForward(ctx, small)
	})
	runtime.KeepAlive(mailbox)
	t.Logf("forwarding a %d MiB message grew the heap by %d bytes", testMailStreamByteCount>>20, growth)
	if err != nil || decision != mailForwardForwarded {
		t.Fatalf("the forward %q: %v", decision, err)
	}
	path, _ := MailOutboxPath(mailForwardEffectKey(mailForwardEffectKeyLabel, small.Id))
	sum := hashing.sum(path)
	if sum == nil || sum.size < message.Size() || !bytes.Contains(sum.head, []byte(MailForwardedHeader+": 1\r\n")) {
		t.Fatalf("o/ holds no forward of the message: %+v", sum)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("forwarding a %d byte message grew the heap by %d bytes", message.Size(), growth)
	}
}

// The forward world's parts with the mailbox's store replaced.
type testMailSendForwardParts struct {
	*testMailBurnerReplyParts
	mailbox mailStore
}

func (self *testMailSendForwardParts) store(repoId Id) mailStore {
	return self.mailbox
}

// A mailbox whose file at path is source, which the store beneath it holds a stand-in of at version 1: Read makes it
// whole, and ReadBlob writes it into a blob on sealed, as the store over evs does.
type testMailSendServingStore struct {
	*mailTestStore
	path   string
	source BlobSource
	sealed SidecarStore
}

func (self *testMailSendServingStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if path != self.path || self.mailTestStore.file(path) == nil {
		return self.mailTestStore.Read(ctx, path, maxByteCount)
	}
	if int64(maxByteCount) < self.source.Size() {
		return nil, 0, ErrMailStoreTooLarge
	}
	content := make([]byte, self.source.Size())
	if read, err := self.source.ReadAt(content, 0); read != len(content) {
		return nil, 0, err
	}
	return content, self.mailTestStore.file(path).version, nil
}

func (self *testMailSendServingStore) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	if path != self.path || self.mailTestStore.file(path) == nil {
		return self.mailTestStore.ReadBlob(ctx, path, maxByteCount)
	}
	reader := NewBlobReader(self.source)
	defer reader.Close()
	content, err := CopyToBlob(self.sealed, NewBlobBudget(DefaultEvsSettings().DeltaBaseMemoryByteCount), reader, max(maxByteCount, 0))
	if errors.Is(err, ErrBlobTooLarge) {
		return nil, 0, ErrMailStoreTooLarge
	}
	if err != nil {
		return nil, 0, err
	}
	return content, self.mailTestStore.file(path).version, nil
}

// Item 11, the outbox read: a 40 MiB o/ entry is read into a blob, its Signed taken whole and its message verified by
// a hash read at offsets, then removed at the version it stands at, its bytes never held: the entry verifies, its
// message is 40 MiB, it is gone, and the heap grows by less than the working set.
func TestMailSmtpMailboxWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	ctx := context.Background()
	signer := newTestMailOutboxSigner(NewId())
	message := newTestMailStreamMessage(testMailStreamByteCount)
	effectKey := testMailOutboxEffectKey()
	signed, err := SignSmtpOutboxEntry(&SmtpOutboundMessage{
		EffectKey: effectKey, Sender: "bounces+testtoken@b.acme.root.example", Recipients: []string{"someone@outside.example"}, Source: message,
	}, signer.sign)
	if err != nil {
		t.Fatal(err)
	}
	path, _ := MailOutboxPath(effectKey)
	underneath := newMailTestStore()
	if _, err := underneath.Write(ctx, []*mailStoreWrite{{Path: path, Content: []byte("a stand-in"), CreateOnce: true}}); err != nil {
		t.Fatal(err)
	}
	store := &testMailSendServingStore{
		mailTestStore: underneath, path: path, source: BlobConcat(bytes.NewReader(mailOutboxFilePrefix(signed)), message),
		sealed: testMailStreamSealedStore(t),
	}
	mailbox := newMailSmtpMailbox(store, nil, nil, nil, nil)
	memberKey := func(sidecarId Id) ed25519.PublicKey {
		if sidecarId == signer.sidecarId {
			return signer.publicKey()
		}
		return nil
	}

	var messageByteCount int64
	var verifyErr, removeErr error
	growth := evsHeapGrowthWhile(t, func() {
		file, err := mailbox.ReadOutbox(ctx, effectKey)
		if err != nil {
			verifyErr = err
			return
		}
		var verified *SmtpOutboxMessage
		verified, verifyErr = verifySmtpOutboxEntry(file, memberKey)
		if verified != nil {
			messageByteCount = verified.Message.Source.Size()
		}
		file.Close()
		removeErr = mailbox.RemoveOutbox(ctx, effectKey)
	})
	runtime.KeepAlive(store)
	t.Logf("reading, verifying and removing a %d MiB o/ entry grew the heap by %d bytes", testMailStreamByteCount>>20, growth)
	if verifyErr != nil || messageByteCount != message.Size() {
		t.Fatalf("the entry of %d bytes: %v", messageByteCount, verifyErr)
	}
	if removeErr != nil || underneath.file(path) != nil {
		t.Fatalf("the removal: %v", removeErr)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("reading a %d byte o/ entry grew the heap by %d bytes", message.Size(), growth)
	}
}

// Lines of line, count of them, made at any offset as they are read.
type testMailSendRepeated struct {
	line  []byte
	count int64
}

func (self *testMailSendRepeated) Size() int64 {
	return int64(len(self.line)) * self.count
}

func (self *testMailSendRepeated) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || self.Size() <= off {
		return 0, io.EOF
	}
	short := self.Size()-off < int64(len(p))
	if short {
		p = p[:self.Size()-off]
	}
	read := 0
	for read < len(p) {
		at := off + int64(read)
		read += copy(p[read:], self.line[at%int64(len(self.line)):])
	}
	if short {
		return read, io.EOF
	}
	return read, nil
}

// Item 11, the SMTP sender: a 40 MiB message is assembled for SMTP and signed, its body taken in place where it may go
// as it is and re-encoded into a blob on disk where it may not, bh= hashed as it passes and the signed message a view of
// the signed header and the body: the signed message is ByteCount's length, and the heap grows by less than the working
// set either way.
func TestSmtpAssembleWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	header := testAssembleCrlf("From: Ann <ann@"+testAssembleDomain+">", "To: bob@outside.example", "Subject: Large",
		"Message-ID: <"+testAssembleMessageId+">", "Content-Type: text/plain; charset=utf-8", "", "")
	sealed := testMailStreamSealedStore(t)
	for _, line := range []string{"the quick brown fox jumps over the lazy dog\r\n", "caf\xc3\xa9 au lait, cr\xc3\xa8me br\xc3\xbbl\xc3\xa9e\r\n"} {
		body := &testMailSendRepeated{line: []byte(line), count: testMailStreamByteCount / int64(len(line))}
		message := BlobConcat(bytes.NewReader(header), body)
		var signedByteCount, wantByteCount uint64
		var err error
		growth := evsHeapGrowthWhile(t, func() {
			wire, assembleErr := AssembleSmtpMessage(&SmtpAssembleArgs{
				Source: message, Store: sealed, HeaderFromDomain: testAssembleDomain, MessageIdDomain: testAssembleDomain, Now: testAssembleNow,
			})
			if assembleErr != nil {
				err = assembleErr
				return
			}
			defer wire.Close()
			wantByteCount, err = wire.ByteCount(SmtpModeBdat)
			if err != nil {
				return
			}
			signed, signErr := smtpDkimSignSource(wire, &SmtpDkimSignArgs{
				Signer: newTestAssembleSigner(), Issued: testAssembleIssued(), SignTime: testAssembleNow, ExpireTimeout: 7 * 24 * time.Hour,
			})
			if signErr != nil {
				err = signErr
				return
			}
			reader := NewBlobReader(signed)
			read, copyErr := io.Copy(sha256.New(), reader)
			reader.Close()
			signedByteCount, err = uint64(read), copyErr
		})
		runtime.KeepAlive(body)
		t.Logf("assembling and signing a %d MiB message of %q lines grew the heap by %d bytes", message.Size()>>20, line, growth)
		if err != nil || signedByteCount != wantByteCount || signedByteCount < uint64(message.Size()) {
			t.Fatalf("signed %d bytes, ByteCount %d: %v", signedByteCount, wantByteCount, err)
		}
		if evsTestWorkingSetByteCount <= growth {
			t.Errorf("assembling a %d byte message grew the heap by %d bytes", message.Size(), growth)
		}
	}
}

// Item D, the IMAP UID file: a folder of FolderMaxMessageCount's 100,000 messages takes its UIDs from a sorted run on
// disk, its 3.6 MB never held, and again with one message more: the UIDs rise in the keys' order, the second
// assignment keeps every UID and gives the new message the next, and the heap grows by less than the working set.
func TestMailImapUidsWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	settings := DefaultMailImapSettings()
	uids := newMailImapUids(testMailStreamSealedStore(t), &mailTestClock{now: time.UnixMilli(1793923200000)}, settings)
	repoId := NewId()
	keys := make([]MailImapKey, settings.FolderMaxMessageCount-1)
	for index := range keys {
		keys[index] = MailImapKey{RepoId: repoId, Id: NewId()}
	}
	more := append(keys[:len(keys):len(keys)], MailImapKey{RepoId: repoId, Id: NewId()})

	var first, second *mailImapAssignment
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		if first, err = uids.Assign(MailImapFolderInbox, keys); err != nil {
			return
		}
		second, err = uids.Assign(MailImapFolderInbox, more)
	})
	runtime.KeepAlive(keys)
	runtime.KeepAlive(more)
	t.Logf("assigning %d UIDs twice grew the heap by %d bytes", len(more), growth)
	if err != nil || first.Uids[0] != 1 || first.Uids[len(keys)-1] != uint32(len(keys)) || second.Validity != first.Validity {
		t.Fatalf("the assignments: %v", err)
	}
	for index := range keys {
		if second.Uids[index] != first.Uids[index] {
			t.Fatalf("key %d moved from UID %d to %d", index, first.Uids[index], second.Uids[index])
		}
	}
	if second.Uids[len(keys)] != uint32(len(more)) || second.Next != uint32(len(more))+1 {
		t.Fatalf("the new message took UID %d, next %d", second.Uids[len(keys)], second.Next)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("assigning %d UIDs grew the heap by %d bytes", len(more), growth)
	}
}

// Item D, the send watch: over 40,000 or/ records, each naming a send at two domains, a read is the baseline and the
// next, after one record changed, raises once, each merging or/ with the last read on disk a shard and a record at a
// time: the heap grows by less than the working set.
func TestMailSendWatchWorkingSetStaysUnder4MiB(t *testing.T) {
	if evsHeapProbeInChild(t) {
		return
	}
	world := newMailSendResultTestWorld(t)
	ctx := context.Background()
	world.client.stateLock.Lock()
	world.client.store = &testMailSendSplitStore{SidecarStore: world.client.store, disk: testMailStreamSealedStore(t)}
	world.client.stateLock.Unlock()
	now := time.UnixMilli(testMailIngestPushMillis)
	record := func(sendId Id, outcome SmtpOutcomeKind) []byte {
		built, err := SmtpMailboxOutcomeRecord([]*SmtpDomainOutcome{
			{Domain: "a.example", Outcome: outcome, UpdateTime: now},
			{Domain: "b.example", Outcome: SmtpOutcomeQueued, UpdateTime: now},
		}, &protocol.MailOutcomeRecord{SendId: sendId.Bytes()})
		if err != nil {
			t.Fatal(err)
		}
		content, err := proto.MarshalOptions{Deterministic: true}.Marshal(built)
		if err != nil {
			t.Fatal(err)
		}
		return content
	}
	const recordCount = 40000
	var changedKey []byte
	var changedSend Id
	for index := range recordCount {
		effectKey, sendId := testMailOutboxEffectKey(), NewId()
		path, _ := MailOutcomePath(effectKey)
		if _, err := world.ingest.store.Write(ctx, []*mailStoreWrite{{Path: path, Content: record(sendId, SmtpOutcomeQueued)}}); err != nil {
			t.Fatal(err)
		}
		if index == recordCount/2 {
			changedKey, changedSend = effectKey, sendId
		}
	}
	changedPath, _ := MailOutcomePath(changedKey)
	changedContent := record(changedSend, SmtpOutcomeSent)

	var baseline, raised int
	var err error
	growth := evsHeapGrowthWhile(t, func() {
		if baseline, err = world.client.passSendWatch(ctx); err != nil {
			return
		}
		_, version, readErr := world.ingest.store.Read(ctx, changedPath, 64*1024)
		if readErr != nil {
			err = readErr
			return
		}
		if _, err = world.ingest.store.Write(ctx, []*mailStoreWrite{{Path: changedPath, Content: changedContent, IfVersion: version}}); err != nil {
			return
		}
		raised, err = world.client.passSendWatch(ctx)
	})
	runtime.KeepAlive(changedContent)
	t.Logf("two reads of %d or/ records grew the heap by %d bytes", recordCount, growth)
	if err != nil || baseline != 0 || raised != 1 {
		t.Fatalf("the baseline raised %d and the next read %d: %v", baseline, raised, err)
	}
	if sends := world.mailSends(); len(sends) != 1 || sends[0] != changedSend {
		t.Fatalf("raised for %v", sends)
	}
	if evsTestWorkingSetByteCount <= growth {
		t.Errorf("reading %d or/ records grew the heap by %d bytes", recordCount, growth)
	}
}

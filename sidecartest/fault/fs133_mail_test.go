//go:build !sidecar_http && !sidecar_page && !ios_extension

// FS-133's mail case on T2 (§11.12's mail row, D-EVS-78; owner decision 816; STORAGE-814 T59): a mailbox, a singleton,
// meets the destination's of the same member, and merge is the union of their messages, each once. Through
// sidecar.MailMerge over a source and a destination held in memory here: every source message the destination lacks
// is deposited with its m/ as stored and a trailer carrying its own row, untouched; one the destination holds by id
// is skipped; a rerun deposits nothing for what the destination took; and the engine's registry offers the merge for
// a mailbox and a group inbox. The destination's ingest of those deposits, labels kept and rows marked merged, is the
// sidecar package's TestMailMergeUnitesByMessageIdKeepingLabels, where ingest's stand-ins live.

package fault

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A mail repo's files in memory, as both ends of the merge read them.
type fs133MailRepo struct {
	stateLock sync.Mutex
	files     map[string][]byte
	// the destination's: each deposit's plaintext, and each flag op carried, in order
	deposits [][]byte
	flags    [][]byte
	// the paths that stood and were removed
	removed map[string]bool
	// the devices that the repo's network knows
	signerIds []sidecar.Id
}

func newFs133MailRepo() *fs133MailRepo {
	return &fs133MailRepo{files: map[string][]byte{}}
}

func (self *fs133MailRepo) put(path string, content []byte) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.files[path] = content
}

func (self *fs133MailRepo) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	content, ok := self.files[path]
	if !ok {
		return nil, 0, sidecar.ErrEvsPathAbsent
	}
	if maxByteCount < len(content) {
		return nil, 0, sidecar.ErrMailStoreTooLarge
	}
	return bytes.Clone(content), 1, nil
}

func (self *fs133MailRepo) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*sidecar.Blob, uint64, error) {
	content, version, err := self.Read(ctx, path, int(maxByteCount))
	if err != nil {
		return nil, 0, err
	}
	return sidecar.BlobOf(content), version, nil
}

func (self *fs133MailRepo) List(ctx context.Context, directory string) ([]string, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	names := []string{}
	for path := range self.files {
		if rest, ok := strings.CutPrefix(path, directory+"/"); ok {
			name, _, _ := strings.Cut(rest, "/")
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	if len(names) == 0 {
		return nil, sidecar.ErrEvsPathAbsent
	}
	slices.Sort(names)
	return names, nil
}

func (self *fs133MailRepo) Erasures(ctx context.Context, afterVersion uint64) ([]*sidecar.EvsErasure, error) {
	return nil, nil
}

func (self *fs133MailRepo) Deposit(ctx context.Context, plaintext sidecar.BlobSource) error {
	content, err := io.ReadAll(sidecar.NewBlobReader(plaintext))
	if err != nil {
		return err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.deposits = append(self.deposits, content)
	return nil
}

func (self *fs133MailRepo) AppendFlags(ctx context.Context, month sidecar.MailYearMonth, records [][]byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.flags = append(self.flags, records...)
	return len(records), nil
}

// How many of records no AppendFlags brought.
func (self *fs133MailRepo) LackingFlags(ctx context.Context, month sidecar.MailYearMonth, records [][]byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	lackingCount := 0
	for _, record := range records {
		if !slices.ContainsFunc(self.flags, func(flag []byte) bool { return bytes.Equal(flag, record) }) {
			lackingCount += 1
		}
	}
	return lackingCount, nil
}

func (self *fs133MailRepo) Create(ctx context.Context, path string, content sidecar.BlobSource) (bool, error) {
	contentBytes, err := io.ReadAll(sidecar.NewBlobReader(content))
	if err != nil {
		return false, err
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if _, ok := self.files[path]; ok || self.removed[path] {
		return false, nil
	}
	self.files[path] = contentBytes
	return true, nil
}

func (self *fs133MailRepo) Stood(ctx context.Context, path string) (bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	_, ok := self.files[path]
	return ok || self.removed[path], nil
}

// The deposits whose message has no file yet: put stands for the ingest that files it.
func (self *fs133MailRepo) DepositedIds(ctx context.Context) (map[sidecar.Id]bool, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	ids := map[sidecar.Id]bool{}
	for _, plaintext := range self.deposits {
		_, trailer, err := fs133MailDeposit(plaintext)
		if err != nil {
			return nil, err
		}
		id, err := sidecar.IdFromBytes(trailer.GetMerged().GetId())
		if err != nil {
			return nil, err
		}
		if _, ok := self.files[sidecar.MailMessagePath(sidecar.MailYearMonthOf(trailer.GetMerged().GetTime()), id)]; !ok {
			ids[id] = true
		}
	}
	return ids, nil
}

// The source here got no mail that it did not file.
func (self *fs133MailRepo) UnfiledCount(ctx context.Context, isErased func(messageId sidecar.Id, opens bool) bool) (int, error) {
	return 0, nil
}

// Whether the repo's network knows the device that signed a waiting send.
func (self *fs133MailRepo) SendsFor(signerId sidecar.Id) bool {
	return slices.Contains(self.signerIds, signerId)
}

// Removes path, which then stood once.
func (self *fs133MailRepo) remove(path string) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	delete(self.files, path)
	if self.removed == nil {
		self.removed = map[string]bool{}
	}
	self.removed[path] = true
}

// A deposit's message and trailer, split from its tail as ingest splits it.
func fs133MailDeposit(plaintext []byte) ([]byte, *protocol.MailDeposit, error) {
	length := int(binary.BigEndian.Uint32(plaintext[len(plaintext)-4:]))
	trailerAt := len(plaintext) - 4 - length
	trailer := &protocol.MailDeposit{}
	err := proto.Unmarshal(plaintext[trailerAt:len(plaintext)-4], trailer)
	return plaintext[:trailerAt], trailer, err
}

func fs133MailSplit(t *testing.T, plaintext []byte) ([]byte, *protocol.MailDeposit) {
	t.Helper()
	message, trailer, err := fs133MailDeposit(plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return message, trailer
}

func TestFs133MailMergeUnitesEachMessageOnce(t *testing.T) {
	ctx := context.Background()
	receiveMillis := uint64(1794312000000)
	month := sidecar.MailYearMonthOf(receiveMillis)
	source := newFs133MailRepo()
	rows := []*protocol.IndexEntry{}
	segment := &protocol.MailIndexSegment{}
	for index, label := range []protocol.MailTlsLabel{protocol.MailTlsLabel_MAIL_TLS_VALIDATED, protocol.MailTlsLabel_MAIL_TLS_OPPORTUNISTIC, protocol.MailTlsLabel_MAIL_TLS_MEMBER_SIGNED} {
		id := sidecar.NewId()
		row := &protocol.IndexEntry{
			Id: id.Bytes(), Address: "ada@acme.root.example", Time: receiveMillis + uint64(index), Subject: "message", Size: 64,
			TlsLabel: label,
		}
		rows = append(rows, row)
		segment.Entries = append(segment.Entries, row)
		source.put(sidecar.MailMessagePath(month, id), []byte("Received: by the source\r\nSubject: message\r\n\r\nbody\r\n"))
	}
	encoded, err := proto.Marshal(segment)
	if err != nil {
		t.Fatal(err)
	}
	source.put(sidecar.MailIndexPath(month, 0), encoded)
	destination := newFs133MailRepo()
	// the destination holds the first message already, as a same-id repo does
	heldId, _ := sidecar.IdFromBytes(rows[0].GetId())
	destination.put(sidecar.MailMessagePath(month, heldId), []byte("the destination's copy"))

	merge := &sidecar.MailMergeArgs{Source: source, Destination: destination}
	result, err := sidecar.MailMerge(ctx, merge)
	if err != nil {
		t.Fatal(err)
	}
	if result.Written != 2 || result.Kept != 1 || len(destination.deposits) != 2 {
		t.Fatalf("the merge: %+v, %d deposits", result, len(destination.deposits))
	}
	for index, plaintext := range destination.deposits {
		message, trailer := fs133MailSplit(t, plaintext)
		row := rows[index+1]
		id, _ := sidecar.IdFromBytes(row.GetId())
		if !bytes.Equal(message, source.files[sidecar.MailMessagePath(month, id)]) {
			t.Fatalf("deposit %d: not the source's m/", index)
		}
		if trailer.GetVersion() != 1 || !proto.Equal(trailer.GetMerged(), row) || !slices.Equal(trailer.GetRecipients(), []string{row.GetAddress()}) ||
			trailer.GetReceiverSidecarId() != nil || trailer.GetEvidence() != nil {
			t.Fatalf("deposit %d: trailer %v", index, trailer)
		}
	}
	// the destination took them: a rerun deposits nothing
	for _, row := range rows[1:] {
		id, _ := sidecar.IdFromBytes(row.GetId())
		destination.put(sidecar.MailMessagePath(month, id), []byte("ingested"))
	}
	again, err := sidecar.MailMerge(ctx, merge)
	if err != nil || again.Written != 0 || again.Kept != 3 || len(destination.deposits) != 2 {
		t.Fatalf("a rerun: %+v, %v, %d deposits", again, err, len(destination.deposits))
	}
	// past the rows a merge carries: refused before anything is written
	settings := sidecar.DefaultMailMergeSettings()
	settings.MessageMaxCount = 2
	fresh := newFs133MailRepo()
	if _, err := sidecar.MailMerge(ctx, &sidecar.MailMergeArgs{Source: source, Destination: fresh, Settings: settings}); !errors.Is(err, sidecar.ErrStorageMergeRefused) || len(fresh.deposits) != 0 {
		t.Fatalf("past the bound: %v, %d deposits", err, len(fresh.deposits))
	}
}

// The mail that waits to be sent moves with its mailbox: each entry of the source's outbox stands in the destination with
// its send's outcomes, and the forwarding and the spam model beside them, the destination's own kept, while an approved
// recipient stays with the source, since it lets mail go unasked; and one a host of the member's sent there is not
// brought back by a rerun, which would send it twice.
func TestFs133MailMergeCarriesTheMailThatWaits(t *testing.T) {
	ctx := context.Background()
	key := bytes.Repeat([]byte{7}, 32)
	outboxPath, err := sidecar.MailOutboxPath(key)
	if err != nil {
		t.Fatal(err)
	}
	outcomePath, err := sidecar.MailOutcomePath(key)
	if err != nil {
		t.Fatal(err)
	}
	approvalPath := sidecar.MailRecipientApprovalPath("ada", "someone@outside.example")
	// an entry as the outbox writes it: its signed part's length, that part and the message
	signerId := sidecar.NewId()
	signed, err := proto.Marshal(&bridge.Signed{SignerId: signerId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	entry := slices.Concat(binary.BigEndian.AppendUint32(nil, uint32(len(signed))), signed, []byte("its message"))
	source := newFs133MailRepo()
	source.put(outboxPath, entry)
	source.put(outcomePath, []byte("its outcomes so far"))
	source.put(approvalPath, []byte("the source's approval"))
	source.put(sidecar.MailForwardPath, []byte("the source's forwarding"))
	source.put(sidecar.MailSpamModelPath, []byte("the source's model"))
	destination := newFs133MailRepo()
	destination.put(sidecar.MailForwardPath, []byte("the destination's forwarding"))

	merge := &sidecar.MailMergeArgs{Source: source, Destination: destination}
	// a send of a device that the destination doesn't know is not left out in silence
	if _, err := sidecar.MailMerge(ctx, merge); !errors.Is(err, sidecar.ErrStorageMergeRefused) || len(destination.files) != 1 {
		t.Fatalf("a send of an unknown device: %v, %d files", err, len(destination.files))
	}
	destination.signerIds = []sidecar.Id{signerId}
	result, err := sidecar.MailMerge(ctx, merge)
	if err != nil || result.Written != 3 || result.Kept != 1 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	for path, want := range map[string]string{
		outboxPath: string(entry), outcomePath: "its outcomes so far", approvalPath: "",
		sidecar.MailForwardPath: "the destination's forwarding", sidecar.MailSpamModelPath: "the source's model",
	} {
		if got := string(destination.files[path]); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	// a host sent it, wrote its outcome and removed the entry
	destination.put(outcomePath, []byte("sent"))
	destination.remove(outboxPath)
	if again, err := sidecar.MailMerge(ctx, merge); err != nil || again.Written != 0 {
		t.Fatalf("a rerun: %+v, %v", again, err)
	}
	if _, ok := destination.files[outboxPath]; ok || string(destination.files[outcomePath]) != "sent" {
		t.Fatal("a rerun brought back a mail that was sent")
	}
}

// The mail repos are singletons whose clash offers merge: the engine finds the mail merge for a mailbox and, by its
// address, a group inbox.
func TestFs133MailMergeIsOffered(t *testing.T) {
	merges := sidecar.StorageMerges()
	if merges.Lookup(protocol.RepoKind_REPO_KIND_MAILBOX) == nil {
		t.Fatal("no mail merge registered")
	}
	if merges.Lookup(protocol.RepoKind_REPO_KIND_MAILCFG) == nil {
		t.Fatal("no mailcfg merge registered")
	}
}

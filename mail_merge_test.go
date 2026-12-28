//go:build !ios_extension && !sidecar_http

// The mail merge (STORAGE-814 T59; §11.12's mail row, D-EVS-78; FS-133's mail case; question
// storage-plan-mail-merge-label) on ingest's stand-ins: a source mailbox's messages, ingested there with their labels,
// deposited into a destination mailbox and ingested there under their own ids and rows, marked merged, one the
// destination holds already skipped and one the source erased left behind; saved entries created where absent; a
// rerun writing nothing; a merged row from a depositor that does not write the repo dropped with an alarm; and the
// refusals made before anything is written.

package sidecar

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A source repo of the merge: the ingest world's files, its deposits and its erasure ref.
type mailMergeTestSource struct {
	*mailTestStore
	repo *mailIngestTestRepo
	// told of each read of a message's body, by its path
	onRead func(path string)
	// what a read of a path answers instead of its content
	readErrs map[string]error
}

func (self *mailMergeTestSource) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if err := self.readErrs[path]; err != nil {
		return nil, 0, err
	}
	return self.mailTestStore.Read(ctx, path, maxByteCount)
}

func (self *mailMergeTestSource) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	if self.onRead != nil && strings.HasPrefix(path, mailMessageFamily+"/") {
		self.onRead(path)
	}
	return mailTestReadBlob(ctx, self, path, maxByteCount)
}

func (self *mailMergeTestSource) UnfiledCount(ctx context.Context, isErased func(messageId Id, opens bool) bool) (int, error) {
	return (&mailMergeEvsSource{deposits: self.repo}).UnfiledCount(ctx, isErased)
}

func (self *mailMergeTestSource) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	return self.repo.Erasures(ctx, afterVersion)
}

// What a write of the merge answers where a test cuts it.
var errMailMergeTestCut = errors.New("cut by the test")

// A destination repo of the merge: the ingest world's files, and its deposit refs, into which the merging device
// deposits as itself.
type mailMergeTestDestination struct {
	world    *mailIngestTestWorld
	merger   Id
	deposits int
	// the files' store where it isn't the world's own
	store mailStore
	// the devices whose waiting sends it takes
	senders map[Id]bool
	// called before the next write, once: what another run does first
	beforeWrite func()
	// the writes so far, and the one that fails before it lands or lands and loses its answer; 0 for none
	writeCount int
	cutAt      int
	loseAt     int
	// told of each deposit
	onDeposit func(byteCount int64)
}

// One write of the merge, cut where the test says so.
func (self *mailMergeTestDestination) land(write func() error) error {
	if before := self.beforeWrite; before != nil {
		self.beforeWrite = nil
		before()
	}
	self.writeCount += 1
	at := self.writeCount
	if at == self.cutAt {
		return errMailMergeTestCut
	}
	if err := write(); err != nil {
		return err
	}
	if at == self.loseAt {
		return errMailMergeTestCut
	}
	return nil
}

func (self *mailMergeTestDestination) files() mailStore {
	if self.store != nil {
		return self.store
	}
	return self.world.store
}

func (self *mailMergeTestDestination) List(ctx context.Context, directory string) ([]string, error) {
	return self.files().List(ctx, directory)
}

func (self *mailMergeTestDestination) Erasures(ctx context.Context, afterVersion uint64) ([]*EvsErasure, error) {
	return self.world.repo.Erasures(ctx, afterVersion)
}

func (self *mailMergeTestDestination) DepositedIds(ctx context.Context) (map[Id]bool, error) {
	ids := map[Id]bool{}
	settings := DefaultMailMergeSettings()
	err := mailMergeDeposits(ctx, self.world.repo, self.merger, func(messageId Id, body BlobSource) error {
		_, deposit, err := mailOpenDeposit(body, settings.DepositMaxByteCount, settings.TrailerMaxByteCount)
		if err != nil {
			return err
		}
		id, err := IdFromBytes(deposit.GetMerged().GetId())
		ids[id] = true
		return err
	})
	return ids, err
}

func (self *mailMergeTestDestination) Deposit(ctx context.Context, plaintext BlobSource) error {
	content, err := io.ReadAll(NewBlobReader(plaintext))
	if err != nil {
		return err
	}
	if self.onDeposit != nil {
		self.onDeposit(plaintext.Size())
	}
	return self.land(func() error {
		self.world.repo.deposit(self.merger, self.merger, content)
		self.deposits += 1
		return nil
	})
}

func (self *mailMergeTestDestination) AppendFlags(ctx context.Context, month MailYearMonth, records [][]byte) (int, error) {
	count := 0
	err := self.land(func() (err error) {
		count, err = NewMailFlagWriter(self.files(), NewMailHlc(nil), self.merger, DefaultMailStoreSettings()).Carry(ctx, month, records)
		return err
	})
	return count, err
}

func (self *mailMergeTestDestination) LackingFlags(ctx context.Context, month MailYearMonth, records [][]byte) (int, error) {
	return NewMailFlagWriter(self.files(), NewMailHlc(nil), self.merger, DefaultMailStoreSettings()).lacking(ctx, month, records)
}

func (self *mailMergeTestDestination) Create(ctx context.Context, path string, content BlobSource) (bool, error) {
	created := false
	err := self.land(func() error {
		_, err := self.files().Write(ctx, []*mailStoreWrite{{Path: path, Source: content, CreateOnce: true}})
		if mailStoreConflictOn(err, path) || errors.Is(err, ErrEvsPathMoved) {
			return nil
		}
		created = err == nil
		return err
	})
	return created, err
}

func (self *mailMergeTestDestination) Stood(ctx context.Context, path string) (bool, error) {
	store := self.world.store
	store.stateLock.Lock()
	defer store.stateLock.Unlock()
	return store.files[path] != nil || store.removed[path], nil
}

func (self *mailMergeTestDestination) SendsFor(signerId Id) bool {
	return self.senders[signerId]
}

// The ingest authority with the merge's question answered: the writers named.
type mailMergeTestAuthority struct {
	*mailIngestTestAuthority
	writers map[Id]bool
}

func (self *mailMergeTestAuthority) MergeWriter(repoId Id, depositorId Id, pin *bridge.AuthPin) bool {
	return self.writers[depositorId]
}

// Every month's rows of world by id: a received deposit's under its sealed receive time's month, a same-network one's
// under its push's.
func mailMergeTestRows(t *testing.T, world *mailIngestTestWorld) map[Id]*protocol.IndexEntry {
	t.Helper()
	rows := map[Id]*protocol.IndexEntry{}
	names, err := world.store.List(context.Background(), mailIndexFamily)
	if errors.Is(err, ErrEvsPathAbsent) {
		return rows
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		month, ok := ParseMailYearMonth(name)
		if !ok {
			t.Fatalf("an i/ month %q", name)
		}
		for _, entry := range world.entries(month) {
			id, err := IdFromBytes(entry.GetId())
			if err != nil {
				t.Fatal(err)
			}
			rows[id] = entry
		}
	}
	return rows
}

// Every op of month's f/ in store, segment by segment.
func mailMergeTestOps(t *testing.T, store *mailTestStore, month MailYearMonth) []*protocol.MailFlagOp {
	t.Helper()
	ops := []*protocol.MailFlagOp{}
	for n := uint64(0); ; n += 1 {
		file := store.file(MailFlagPath(month, n))
		if file == nil {
			return ops
		}
		segment := &protocol.MailFlagSegment{}
		if err := proto.Unmarshal(file.content, segment); err != nil {
			t.Fatal(err)
		}
		ops = append(ops, segment.GetOps()...)
	}
}

// A same-network deposit of message by sender, whose signer may send as its From.
func (self *mailIngestTestWorld) depositSameNetwork(sender Id, message []byte) *mailIngestTestDeposit {
	self.t.Helper()
	self.authority.maySend[sender.String()+" ada@sender.example"] = true
	trailer := &protocol.MailDeposit{Version: mailFormatVersion, MailFrom: []byte("ada@sender.example"), Recipients: []string{testMailIngestRecipient}}
	return self.repo.deposit(sender, sender, testMailIngestPlaintext(self.t, message, trailer))
}

// The merge's union: each source message the destination lacks deposited and ingested there under its own id, month
// and row, its labels the source's and the row marked merged, its m/ the source's bytes; one the destination holds by
// id skipped; one the source erased left behind, its flags with it; the person's flags carried as they stood; saved
// entries created where absent, the destination's kept; and a rerun writes nothing.
func TestMailMergeUnitesByMessageIdKeepingLabels(t *testing.T) {
	ctx := context.Background()
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	source := newMailIngestTestWorld(t)
	received := source.depositMessage(testMailIngestMessage("Received", "from outside"))
	held := source.depositMessage(testMailIngestMessage("Held", "on both sides"))
	erased := source.depositMessage(testMailIngestMessage("Erased", "gone"))
	member := source.depositSameNetwork(NewId(), testMailIngestMessage("Member", "signed by its sender"))
	source.ingest(source.ingestor(nil))
	sourceRows := mailMergeTestRows(t, source)
	if len(sourceRows) != 4 || sourceRows[member.id].GetTlsLabel() != protocol.MailTlsLabel_MAIL_TLS_MEMBER_SIGNED {
		t.Fatalf("the source's rows: %v", sourceRows)
	}
	// the person's flags in the source: read, a sent copy's label, and a trash on the message it then erased
	memberMonth := MailYearMonthOf(sourceRows[member.id].GetTime())
	sourceOps, err := NewMailFlagWriter(source.store, NewMailHlc(nil), NewId(), DefaultMailStoreSettings()).Apply(ctx, []*MailFlagChange{
		{Month: month, MessageId: received.id, Kind: protocol.MailFlagKind_MAIL_FLAG_SEEN, Set: true},
		{Month: memberMonth, MessageId: member.id, Kind: protocol.MailFlagKind_MAIL_FLAG_LABEL, Set: true, Label: MailLabelSent},
		{Month: month, MessageId: erased.id, Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	source.repo.erase(NewId(), mailErasureNote([]mailErasedMessage{{Month: month, MessageId: erased.id}}, nil))
	source.store.put("vault/aa/entry-one", []byte("the source's entry"))
	source.store.put("vault/bb/entry-two", []byte("the source's other entry"))

	destination := newMailIngestTestWorld(t)
	own := destination.depositMessage(testMailIngestMessage("Own", "the destination's"))
	destination.ingest(destination.ingestor(nil))
	// the held message stands in the destination already, as in a same-id repo
	heldPath := MailMessagePath(month, held.id)
	destination.store.put(heldPath, source.store.file(heldPath).content)
	destination.store.put("vault/bb/entry-two", []byte("the destination's entry"))

	merger := NewId()
	target := &mailMergeTestDestination{world: destination, merger: merger}
	merge := &MailMergeArgs{Source: &mailMergeTestSource{mailTestStore: source.store, repo: source.repo}, Destination: target}
	result, err := MailMerge(ctx, merge)
	if err != nil {
		t.Fatal(err)
	}
	// two messages and one saved entry written; the held message and the destination's saved entry kept
	if result.Written != 3 || result.Kept != 2 || target.deposits != 2 {
		t.Fatalf("the merge: %+v, %d deposits", result, target.deposits)
	}

	authority := &mailMergeTestAuthority{mailIngestTestAuthority: destination.authority, writers: map[Id]bool{merger: true}}
	pass := destination.ingest(destination.ingestor(func(args *MailIngestArgs) { args.Authority = authority }))
	if pass.Ingested != 2 || pass.Consumed != 2 || len(destination.alarms) != 0 {
		t.Fatalf("the destination's pass: %+v, alarms %v", pass, destination.alarmKinds())
	}
	rows := mailMergeTestRows(t, destination)
	if len(rows) != 3 || rows[own.id] == nil || rows[own.id].GetMerged() {
		t.Fatalf("the destination's rows: %v", rows)
	}
	for _, id := range []Id{received.id, member.id} {
		row := rows[id]
		if row == nil || !row.GetMerged() {
			t.Fatalf("%s: no merged row: %v", id, row)
		}
		unmarked := proto.CloneOf(row)
		unmarked.Merged = false
		if !proto.Equal(unmarked, sourceRows[id]) {
			t.Fatalf("%s: the row is not the source's:\n%v\n%v", id, unmarked, sourceRows[id])
		}
		path := MailMessagePath(MailYearMonthOf(row.GetTime()), id)
		if !bytes.Equal(destination.store.file(path).content, source.store.file(path).content) {
			t.Fatalf("%s: m/ is not the source's", id)
		}
	}
	if rows[member.id].GetTlsLabel() != protocol.MailTlsLabel_MAIL_TLS_MEMBER_SIGNED {
		t.Fatalf("a member-signed message lost its label: %v", rows[member.id].GetTlsLabel())
	}
	if destination.store.file(MailMessagePath(month, erased.id)) != nil || rows[erased.id] != nil {
		t.Fatal("a message the source erased was carried")
	}
	// the merged messages reach the client as merged, no receiver's deposit
	merged := 0
	for _, message := range destination.messages {
		if message.Merged {
			merged += 1
			if message.ReceiverDeposit || message.Sni != "" {
				t.Fatalf("a merged message read as received: %+v", message)
			}
		}
	}
	if merged != 2 {
		t.Fatalf("%d merged messages announced", merged)
	}
	if got := destination.store.file("vault/aa/entry-one"); got == nil || string(got.content) != "the source's entry" {
		t.Fatalf("the saved entry the destination lacked: %v", got)
	}
	if got := destination.store.file("vault/bb/entry-two"); string(got.content) != "the destination's entry" {
		t.Fatalf("the destination's own saved entry: %q", got.content)
	}
	// the flags came as they stood, clocks and writers kept; the erased message's stayed behind
	carried := append(mailMergeTestOps(t, destination.store, month), mailMergeTestOps(t, destination.store, memberMonth)...)
	if len(carried) != 2 || !slices.ContainsFunc(carried, func(op *protocol.MailFlagOp) bool { return proto.Equal(op, sourceOps[0]) }) ||
		!slices.ContainsFunc(carried, func(op *protocol.MailFlagOp) bool { return proto.Equal(op, sourceOps[1]) }) {
		t.Fatalf("the carried flags %v", carried)
	}

	// a rerun after the destination ingested writes nothing, its flags included
	again, err := MailMerge(ctx, merge)
	if err != nil || again.Written != 0 || again.Kept != 5 || target.deposits != 2 {
		t.Fatalf("a rerun: %+v, %v, %d deposits", again, err, target.deposits)
	}
	if after := append(mailMergeTestOps(t, destination.store, month), mailMergeTestOps(t, destination.store, memberMonth)...); len(after) != 2 {
		t.Fatalf("a rerun carried the flags again: %v", after)
	}
}

// A merge source at some of whose paths a file stands whose key an ERASE destroyed, as one leaves that stopped before it
// removed the path.
type mailMergeErasedTestSource struct {
	*mailMergeTestSource
	erased []string
}

func (self *mailMergeErasedTestSource) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	if slices.Contains(self.erased, path) {
		return nil, 0, ErrEvsErased
	}
	return self.mailMergeTestSource.Read(ctx, path, maxByteCount)
}

func (self *mailMergeErasedTestSource) ReadBlob(ctx context.Context, path string, maxByteCount int64) (*Blob, uint64, error) {
	return mailTestReadBlob(ctx, self, path, maxByteCount)
}

// What the source erased whose path still stands, a saved entry, a record, a waiting mail and a message, stays erased and
// holds back nothing of the rest: the source takes no more writes, so each later run would meet it again.
func TestMailMergePassesOverAnErasedFileWhosePathStands(t *testing.T) {
	month := MailYearMonthOf(testMailIngestReceiveMillis)
	source, destination := newMailIngestTestWorld(t), newMailIngestTestWorld(t)
	kept := source.depositMessage(testMailIngestMessage("Kept", "stays"))
	gone := source.depositMessage(testMailIngestMessage("Gone", "erased"))
	source.ingest(source.ingestor(nil))
	waitingPath, err := MailOutboxPath(bytes.Repeat([]byte{7}, mailEffectKeyByteCount))
	if err != nil {
		t.Fatal(err)
	}
	erased := []string{"vault/aa/entry-one", MailForwardPath, waitingPath, MailMessagePath(month, gone.id)}
	for _, path := range erased[:3] {
		source.store.put(path, []byte("erased"))
	}
	source.store.put("vault/bb/entry-two", []byte("the source's other entry"))
	target := &mailMergeTestDestination{world: destination, merger: NewId()}
	result, err := MailMerge(t.Context(), &MailMergeArgs{
		Source:      &mailMergeErasedTestSource{mailMergeTestSource: &mailMergeTestSource{mailTestStore: source.store, repo: source.repo}, erased: erased},
		Destination: target,
	})
	if err != nil {
		t.Fatal(err)
	}
	// the kept message's deposit and the other saved entry
	if result.Written != 2 || result.Kept != 0 || target.deposits != 1 {
		t.Fatalf("the merge: %+v, %d deposits", result, target.deposits)
	}
	if destination.store.file("vault/bb/entry-two") == nil {
		t.Error("a saved entry after the erased one was not carried")
	}
	for _, path := range erased {
		if destination.store.file(path) != nil {
			t.Errorf("%s came back in the destination", path)
		}
	}
	standing := destination.repo.standing[target.merger]
	if len(standing) != 1 || !bytes.HasPrefix(standing[0].plaintext, source.store.file(MailMessagePath(month, kept.id)).content) {
		t.Errorf("the deposits are not the kept message alone: %d", len(standing))
	}
}

// A merge killed after its deposits and before the destination's ingest: the rerun finds its deposit waiting and makes
// no second one. One made beside another run's is written once by ingest, which consumes the second as present.
func TestMailMergeRerunBeforeIngestWritesEachMessageOnce(t *testing.T) {
	ctx := context.Background()
	source := newMailIngestTestWorld(t)
	source.depositMessage(testMailIngestMessage("Once", "only once"))
	source.ingest(source.ingestor(nil))
	destination := newMailIngestTestWorld(t)
	merger := NewId()
	target := &mailMergeTestDestination{world: destination, merger: merger}
	merge := &MailMergeArgs{Source: &mailMergeTestSource{mailTestStore: source.store, repo: source.repo}, Destination: target}
	target.beforeWrite = func() {
		// a whole run between this one's look at what waits and its deposit
		if result, err := MailMerge(ctx, merge); err != nil || result.Written != 1 {
			t.Fatalf("the run beside: %+v, %v", result, err)
		}
	}
	for _, written := range []int{1, 0} {
		if result, err := MailMerge(ctx, merge); err != nil || result.Written != written || result.Kept != 1-written {
			t.Fatalf("a run: %+v, %v", result, err)
		}
	}
	authority := &mailMergeTestAuthority{mailIngestTestAuthority: destination.authority, writers: map[Id]bool{merger: true}}
	pass := destination.ingest(destination.ingestor(func(args *MailIngestArgs) { args.Authority = authority }))
	if target.deposits != 2 || pass.Ingested != 1 || pass.Present != 1 || pass.Consumed != 2 {
		t.Fatalf("%d deposits, the pass %+v", target.deposits, pass)
	}
	if rows := mailMergeTestRows(t, destination); len(rows) != 1 {
		t.Fatalf("rows %v", rows)
	}
}

// A merged row from a depositor that does not read and write the repo, or from an authority that does not answer the
// merge's question, is dropped with the merged alarm, and the deposit ingested as any other: its own id, no label of
// the source's and no merged mark.
func TestMailMergeTakesAMergedRowOnlyFromAWriter(t *testing.T) {
	ctx := context.Background()
	source := newMailIngestTestWorld(t)
	source.depositMessage(testMailIngestMessage("Claimed", "a label claimed"))
	source.ingest(source.ingestor(nil))
	sourceRows := mailMergeTestRows(t, source)
	for name, answering := range map[string]bool{"a depositor that does not write": true, "an authority that does not answer": false} {
		destination := newMailIngestTestWorld(t)
		depositor := NewId()
		target := &mailMergeTestDestination{world: destination, merger: depositor}
		if _, err := MailMerge(ctx, &MailMergeArgs{Source: &mailMergeTestSource{mailTestStore: source.store, repo: source.repo}, Destination: target}); err != nil {
			t.Fatal(err)
		}
		var authority MailIngestAuthority = destination.authority
		if answering {
			authority = &mailMergeTestAuthority{mailIngestTestAuthority: destination.authority, writers: map[Id]bool{}}
		}
		pass := destination.ingest(destination.ingestor(func(args *MailIngestArgs) { args.Authority = authority }))
		if pass.Ingested != 1 || !slices.Equal(destination.alarmKinds(), []MailIngestAlarmKind{MailIngestAlarmMerged}) {
			t.Fatalf("%s: the pass %+v, alarms %v", name, pass, destination.alarmKinds())
		}
		rows := mailMergeTestRows(t, destination)
		for id, row := range rows {
			// the deposit's own id, read as the same-network deposit it is, with no receiver's results: never the
			// source's row
			if row.GetMerged() || sourceRows[id] != nil || row.GetAuthResults() != nil || row.GetTlsLabel() == protocol.MailTlsLabel_MAIL_TLS_MEMBER_SIGNED {
				t.Fatalf("%s: a dropped claim kept the source's row: %v", name, row)
			}
		}
		if len(rows) != 1 {
			t.Fatalf("%s: rows %v", name, rows)
		}
	}
}

// Every refusal comes before anything is written: past the rows a merge carries, a row past the deposit's bound,
// past the files beside the messages a merge carries, saved ones alone or with the records and the waiting mail, and a merge with nothing to read from or write to.
func TestMailMergeRefusesBeforeItWrites(t *testing.T) {
	ctx := context.Background()
	source := newMailIngestTestWorld(t)
	source.depositMessage(testMailIngestMessage("First", "one"))
	source.depositMessage(testMailIngestMessage("Second", "two"))
	source.ingest(source.ingestor(nil))
	source.store.put("vault/aa/one", []byte("one"))
	source.store.put("vault/aa/two", []byte("two"))
	// an approved recipient stays with the source, and counts for nothing (decision 1347)
	source.store.put("rcpt/aa/one", []byte("one"))
	source.store.put("ra/aa/one", []byte("one"))
	source.store.put("o/aa/two", []byte("two"))
	for name, settings := range map[string]*MailMergeSettings{
		"past the rows": func() *MailMergeSettings {
			settings := DefaultMailMergeSettings()
			settings.MessageMaxCount = 1
			return settings
		}(),
		"a row past the deposit's bound": func() *MailMergeSettings {
			settings := DefaultMailMergeSettings()
			settings.DepositMaxByteCount = 16
			return settings
		}(),
		"past the saved files": func() *MailMergeSettings {
			settings := DefaultMailMergeSettings()
			settings.VaultEntryMaxCount = 1
			return settings
		}(),
		"past the records and the waiting mail": func() *MailMergeSettings {
			settings := DefaultMailMergeSettings()
			settings.VaultEntryMaxCount = 3
			return settings
		}(),
	} {
		destination := newMailIngestTestWorld(t)
		target := &mailMergeTestDestination{world: destination, merger: NewId()}
		_, err := MailMerge(ctx, &MailMergeArgs{Source: &mailMergeTestSource{mailTestStore: source.store, repo: source.repo}, Destination: target, Settings: settings})
		if !errors.Is(err, ErrStorageMergeRefused) || target.deposits != 0 || len(destination.store.paths()) != 0 {
			t.Fatalf("%s: %v, %d deposits, paths %v", name, err, target.deposits, destination.store.paths())
		}
	}
	if _, err := MailMerge(ctx, &MailMergeArgs{}); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("no stores: %v", err)
	}
}

// The engine finds the mail merge for a mailbox's clash and, by storageMigrateMergeKind, a group inbox's, and its
// defaults ride the merges' settings.
func TestMailMergeIsRegisteredForTheMailRepos(t *testing.T) {
	if StorageMerges().Lookup(protocol.RepoKind_REPO_KIND_MAILBOX) == nil {
		t.Fatal("no mailbox merge")
	}
	group := &SidecarMigrationRepo{Kind: protocol.RepoKind_REPO_KIND_GENERAL, GroupAddress: "team@acme.root.example"}
	if StorageMerges().Lookup(storageMigrateMergeKind(group)) == nil {
		t.Fatal("no group inbox merge")
	}
	if DefaultStorageMergeSettings().Mail == nil {
		t.Fatal("no mail merge settings")
	}
}

// The engine's merge over two repos refuses before it writes where this device's own verified state does not give it
// read on the source and read and write on the destination: the stand-in's config holds no ACL state.
func TestMailMergeRefusesWithoutVerifiedRights(t *testing.T) {
	test := newStorageMergeTest(t, protocol.RepoKind_REPO_KIND_MAILBOX)
	posted := test.posted()
	if _, err := storageMergeMail(t.Context(), test.args); !errors.Is(err, ErrStorageMergeRefused) {
		t.Fatalf("the merge: %v", err)
	}
	if test.posted() != posted {
		t.Fatal("a refused merge wrote")
	}
}

// The trailer a merge writes is vectors.yml's deposit-merged, protoc's bytes, then its length: the source's row in
// merged, its address the one recipient.
func TestMailMergeTrailerIsTheVector(t *testing.T) {
	for _, item := range parseMailVectors(t)["messages"] {
		if item["name"] != "deposit-merged" {
			continue
		}
		fromBytes, _, encoded := mailVectorMessages(t, item)
		trailer, err := mailMergeTrailer(fromBytes.(*protocol.MailDeposit).GetMerged())
		if err != nil {
			t.Fatal(err)
		}
		if want := binary.BigEndian.AppendUint32(bytes.Clone(encoded), uint32(len(encoded))); !bytes.Equal(trailer, want) {
			t.Fatalf("the merge's trailer %x, the vector's %x", trailer, want)
		}
		return
	}
	t.Fatal("no deposit-merged vector")
}

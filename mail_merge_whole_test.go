//go:build !ios_extension && !sidecar_http

// The mail merge of a device that gives its whole store over (storage_migrate_merge.go's LeaveBehind and Compare;
// decisions 1339, 1347 and 1363) on mail_merge_test.go's stand-ins: a cut at every write, before it lands and after,
// and a rerun that ends where a run without one does; two runs at once; what either side erased staying erased; the
// trash counting its days from the merge; a mailbox carried a message at a time; what can't come over left out by
// name; and a comparing pass that writes nothing.

package sidecar

import (
	"context"
	"encoding/binary"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A waiting send of signerId, unsigned: a merge reads its signer's name alone, a prover host its signature.
func mailMergeTestSend(t *testing.T, signerId Id, message string) []byte {
	t.Helper()
	signed, err := proto.Marshal(&bridge.Signed{SignerId: signerId.Bytes()})
	if err != nil {
		t.Fatal(err)
	}
	return append(append(binary.BigEndian.AppendUint32(nil, uint32(len(signed))), signed...), message...)
}

// A mailbox with some of everything a merge carries, and what it leaves with the source.
type mailMergeTestMailbox struct {
	*mailIngestTestWorld
	month MailYearMonth
	// the messages, the second one in the trash
	ids []Id
	// the device whose send waits
	senderId Id
	// the files a destination ends up with, by path, and the ones that stay
	files map[string]string
	left  []string
}

func newMailMergeTestMailbox(t *testing.T) *mailMergeTestMailbox {
	t.Helper()
	mailbox := &mailMergeTestMailbox{
		mailIngestTestWorld: newMailIngestTestWorld(t), month: MailYearMonthOf(testMailIngestReceiveMillis), senderId: NewId(),
	}
	for _, subject := range []string{"First", "Second", "Third"} {
		mailbox.ids = append(mailbox.ids, mailbox.depositMessage(testMailIngestMessage(subject, "body")).id)
	}
	mailbox.ingest(mailbox.ingestor(nil))
	_, err := NewMailFlagWriter(mailbox.store, NewMailHlc(nil), NewId(), DefaultMailStoreSettings()).Apply(t.Context(), []*MailFlagChange{
		{Month: mailbox.month, MessageId: mailbox.ids[0], Kind: protocol.MailFlagKind_MAIL_FLAG_SEEN, Set: true},
		{Month: mailbox.month, MessageId: mailbox.ids[1], Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	mailbox.files = map[string]string{
		MailVaultPath(NewId()):                       "a saved login",
		MailReverseAliasKeyPath():                    "the reverse alias key",
		mailShardedPath(mailOutcomeFamily, "sent"):   "what became of a send",
		mailShardedPath(mailOutboxFamily, "waits"):   string(mailMergeTestSend(t, mailbox.senderId, "a waiting send")),
		mailShardedPath(mailReverseAliasFamily, "a"): "a reverse alias",
		mailShardedPath(mailBlockFamily, "choice"):   `{"state":"done"}`,
		MailForwardPath:                              "forwarding",
	}
	rule := mailShardedPath(mailBlockFamily, "rule")
	mailbox.left = []string{rule, mailBlockKeyPath(), mailBlockPublicationPath(), mailShardedPath("rcpt", "approved"), MailProverPath(NewId())}
	for path, content := range mailbox.files {
		mailbox.store.put(path, []byte(content))
	}
	for _, path := range mailbox.left {
		mailbox.store.put(path, []byte("stays"))
	}
	mailbox.store.put(rule, []byte(`{"rule":{"list":"news"}}`))
	return mailbox
}

// The merge of mailbox into a new destination that takes its sender's waiting sends.
func (self *mailMergeTestMailbox) merge() (*mailMergeTestDestination, *MailMergeArgs) {
	target := &mailMergeTestDestination{world: newMailIngestTestWorld(self.t), merger: NewId(), senders: map[Id]bool{self.senderId: true}}
	return target, &MailMergeArgs{
		Source: &mailMergeTestSource{mailTestStore: self.store, repo: self.repo}, Destination: target, LeaveBehind: true,
	}
}

// The destination's own ingest of what the merge deposited.
func (self *mailMergeTestDestination) ingest() *MailIngestPass {
	authority := &mailMergeTestAuthority{mailIngestTestAuthority: self.world.authority, writers: map[Id]bool{self.merger: true}}
	return self.world.ingest(self.world.ingestor(func(args *MailIngestArgs) { args.Authority = authority }))
}

// Requires the comparing pass to find missing things missing and behind things behind, and to write nothing.
func mailMergeTestCompare(t *testing.T, args *MailMergeArgs, missing int, behind int) *StorageMergeResult {
	t.Helper()
	target := args.Destination.(*mailMergeTestDestination)
	paths, writes, deposits := target.world.store.paths(), target.world.store.writeCount, target.deposits
	compare := *args
	compare.Compare = true
	result, err := MailMerge(t.Context(), &compare)
	if err != nil || result.Missing != missing || result.Behind != behind || result.Written != 0 {
		t.Fatalf("the comparing pass: %+v, %v; want %d missing, %d behind", result, err, missing, behind)
	}
	if !slices.Equal(target.world.store.paths(), paths) || target.world.store.writeCount != writes || target.deposits != deposits {
		t.Fatal("the comparing pass wrote")
	}
	return result
}

// Requires the destination to hold mailbox whole: each message once under its own id, each flag once, each file.
func (self *mailMergeTestMailbox) require(target *mailMergeTestDestination) {
	self.t.Helper()
	rows := mailMergeTestRows(self.t, target.world)
	if ids := slices.SortedFunc(maps.Keys(rows), mailIdCompare); !slices.Equal(ids, testMailIdsSorted(self.ids...)) {
		self.t.Fatalf("the rows %v, want %v", ids, self.ids)
	}
	if entries := target.world.entries(self.month); len(entries) != len(self.ids) {
		self.t.Fatalf("%d rows of %d messages", len(entries), len(self.ids))
	}
	if ops := mailMergeTestOps(self.t, target.world.store, self.month); len(ops) != 2 {
		self.t.Fatalf("the flags: %v", ops)
	}
	for path, content := range self.files {
		if file := target.world.store.file(path); file == nil || string(file.content) != content {
			self.t.Fatalf("%s: %v", path, file)
		}
	}
	for _, path := range self.left {
		if target.world.store.file(path) != nil {
			self.t.Fatalf("%s came over", path)
		}
	}
}

// A run cut at each of its writes in turn, before the write lands and after it landed with its answer lost, then run
// again: the destination ends as after a run without a cut, nothing twice and nothing lost, and the comparing pass
// counts what is missing on the way and nothing at the end.
func TestMailMergeGoesOnAfterACutAtEveryWrite(t *testing.T) {
	mailbox := newMailMergeTestMailbox(t)
	stored := mailbox.store.writeCount
	target, args := mailbox.merge()
	// three messages, two flags and the files, none there yet
	total := len(mailbox.ids) + 2 + len(mailbox.files)
	mailMergeTestCompare(t, args, total, 0)
	if result, err := MailMerge(t.Context(), args); err != nil || result.Written != len(mailbox.ids)+len(mailbox.files) || result.Behind != 0 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	// deposited is not filed yet
	mailMergeTestCompare(t, args, len(mailbox.ids), 0)
	target.ingest()
	mailMergeTestCompare(t, args, 0, 0)
	mailbox.require(target)
	writeCount := target.writeCount
	if writeCount < len(mailbox.ids)+len(mailbox.files)+1 {
		t.Fatalf("%d writes", writeCount)
	}
	for at := 1; at <= writeCount; at += 1 {
		for _, isLanded := range []bool{false, true} {
			target, args := mailbox.merge()
			if isLanded {
				target.loseAt = at
			} else {
				target.cutAt = at
			}
			if _, err := MailMerge(t.Context(), args); !errors.Is(err, errMailMergeTestCut) {
				t.Fatalf("cut at %d, landed %t: %v", at, isLanded, err)
			}
			if at%2 == 0 {
				// the destination's ingest may run between the two or not
				target.ingest()
			}
			if _, err := MailMerge(t.Context(), args); err != nil {
				t.Fatalf("again after %d, landed %t: %v", at, isLanded, err)
			}
			if target.deposits != len(mailbox.ids) {
				t.Fatalf("cut at %d, landed %t: %d deposits", at, isLanded, target.deposits)
			}
			target.ingest()
			mailbox.require(target)
			mailMergeTestCompare(t, args, 0, 0)
		}
	}
	if mailbox.store.writeCount != stored {
		t.Fatal("a merge wrote to its source")
	}
}

// A whole second run at each write of a first: the destination holds everything once.
func TestMailMergeOfTwoRunsAtOnceWritesOnce(t *testing.T) {
	mailbox := newMailMergeTestMailbox(t)
	for at := range len(mailbox.ids) + len(mailbox.files) {
		target, args := mailbox.merge()
		beside := *args
		var before func()
		before = func() {
			if target.writeCount < at {
				target.beforeWrite = before
				return
			}
			if _, err := MailMerge(t.Context(), &beside); err != nil {
				t.Fatal(err)
			}
		}
		target.beforeWrite = before
		if _, err := MailMerge(t.Context(), args); err != nil {
			t.Fatal(err)
		}
		target.ingest()
		mailbox.require(target)
		mailMergeTestCompare(t, args, 0, 0)
	}
}

// What one side erased: a message the destination erased doesn't come back, nor its flags; one the source erased and
// the destination holds goes to the destination's trash once and stays put back where the person puts it back; and a
// saved login erased or taken away in the destination stays away.
func TestMailMergeLeavesWhatEitherSideErased(t *testing.T) {
	ctx := t.Context()
	mailbox := newMailMergeTestMailbox(t)
	target, args := mailbox.merge()
	erasedThere, erasedHere := mailbox.ids[0], NewId()
	target.world.repo.erase(NewId(), mailErasureNote([]mailErasedMessage{{Month: mailbox.month, MessageId: erasedThere}}, nil))
	eraserId, erasedAt := NewId(), time.UnixMilli(testMailIngestPushMillis).UTC()
	note := mailErasureNote([]mailErasedMessage{{Month: mailbox.month, MessageId: erasedHere}}, nil)
	mailbox.repo.erasures = append(mailbox.repo.erasures,
		&EvsErasure{Version: 1, ErasureId: NewId(), EraserSidecarId: eraserId, Time: erasedAt, Note: note, Complete: true},
		// a completion of the same erasure names it again
		&EvsErasure{Version: 2, ErasureId: NewId(), EraserSidecarId: NewId(), Time: erasedAt.Add(time.Hour), Note: note, Completion: true})
	target.world.store.put(MailMessagePath(mailbox.month, erasedHere), []byte("held on both sides"))
	erasedLogin, removedLogin := MailVaultPath(NewId()), MailVaultPath(NewId())
	mailbox.store.put(erasedLogin, []byte("erased there"))
	mailbox.store.put(removedLogin, []byte("removed there"))
	target.world.repo.erase(NewId(), []byte(erasedLogin))
	target.world.store.put(removedLogin, []byte("once there"))
	if _, err := target.world.store.Write(ctx, []*mailStoreWrite{{Path: removedLogin, IfVersion: 1, Remove: true}}); err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if _, err := MailMerge(ctx, args); err != nil {
			t.Fatal(err)
		}
		target.ingest()
		mailMergeTestCompare(t, args, 0, 0)
		if rows := mailMergeTestRows(t, target.world); len(rows) != 2 || rows[erasedThere] != nil {
			t.Fatalf("the rows: %v", rows)
		}
		for _, path := range []string{erasedLogin, removedLogin} {
			if target.world.store.file(path) != nil {
				t.Fatalf("%s came back", path)
			}
		}
		trashed := []*protocol.MailFlagOp{}
		for _, op := range mailMergeTestOps(t, target.world.store, mailbox.month) {
			switch {
			case slices.Equal(op.GetMessageId(), erasedThere.Bytes()):
				t.Fatalf("a flag of an erased message came over: %v", op)
			case slices.Equal(op.GetMessageId(), erasedHere.Bytes()):
				trashed = append(trashed, op)
			}
		}
		if len(trashed) != 1 || trashed[0].GetOp() != protocol.MailFlagKind_MAIL_FLAG_TRASH || !trashed[0].GetSet() ||
			!slices.Equal(trashed[0].GetSidecarId(), eraserId.Bytes()) || trashed[0].GetHlc() != MailHlcTick(0, uint64(erasedAt.UnixMilli())) {
			t.Fatalf("the trash of what the source erased: %v", trashed)
		}
	}
	// a put back since is a later op, which the rerun's leaves standing
	later := NewMailHlc(&mailTestClock{now: erasedAt.Add(time.Hour)})
	ops, err := NewMailFlagWriter(target.world.store, later, NewId(), DefaultMailStoreSettings()).Apply(ctx, []*MailFlagChange{
		{Month: mailbox.month, MessageId: erasedHere, Kind: protocol.MailFlagKind_MAIL_FLAG_TRASH, Set: false},
	})
	if err != nil || len(ops) != 1 || ops[0].GetHlc() <= MailHlcTick(0, uint64(erasedAt.UnixMilli())) {
		t.Fatalf("the put back: %v, %v", ops, err)
	}
	mailMergeTestCompare(t, args, 0, 0)
}

// A message trashed in the source long ago stands its 30 days again from the push of the merge.
func TestMailMergeStartsTheTrashsDaysAgain(t *testing.T) {
	ctx := t.Context()
	world := newMailEraseTestWorld(t)
	trashedId := world.ingestMessages("Trashed")[0]
	start := world.clock.Now()
	source := newMailIngestTestWorld(t)
	testMailTrashFlag(t, source.store, &mailTestClock{now: start.Add(-40 * testMailTrashDay)}, world.month, trashedId, protocol.MailFlagKind_MAIL_FLAG_TRASH, true)
	target := &mailMergeTestDestination{world: world.mailIngestTestWorld, merger: NewId(), store: world.eraseStore}
	args := &MailMergeArgs{Source: &mailMergeTestSource{mailTestStore: source.store, repo: source.repo}, Destination: target, LeaveBehind: true}
	if _, err := MailMerge(ctx, args); err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct {
		day    int
		erased []Id
	}{{day: 0}, {day: 29}, {day: 30, erased: []Id{trashedId}}} {
		world.clock.now = start.Add(time.Duration(step.day) * testMailTrashDay)
		// a rerun on the way starts nothing again
		if _, err := MailMerge(ctx, args); err != nil {
			t.Fatal(err)
		}
		shred, err := world.eraser().ShredTrash(ctx)
		if err != nil || !slices.Equal(testMailTrashShredded(shred), step.erased) {
			t.Fatalf("day %d: %+v, %v", step.day, shred, err)
		}
	}
}

// A mailbox of more bytes than the merge holds at once goes a message at a time: no second body is read before the
// first is deposited.
func TestMailMergeHoldsOneMessageAtATime(t *testing.T) {
	source := newMailIngestTestWorld(t)
	const messageCount = 40
	for range messageCount {
		source.depositMessage(testMailIngestMessage("Large", strings.Repeat("a line of a large message\r\n", 1024)))
	}
	source.ingest(source.ingestor(nil))
	target := &mailMergeTestDestination{world: newMailIngestTestWorld(t), merger: NewId()}
	readPath, readCount, byteCount := "", 0, int64(0)
	target.onDeposit = func(depositByteCount int64) {
		if readPath == "" {
			t.Fatal("a deposit of no message read")
		}
		readPath = ""
		byteCount += depositByteCount
	}
	args := &MailMergeArgs{Destination: target, LeaveBehind: true, Source: &mailMergeTestSource{
		mailTestStore: source.store, repo: source.repo, onRead: func(path string) {
			if readPath != "" {
				t.Fatalf("%s read before %s was deposited", path, readPath)
			}
			readPath = path
			readCount += 1
		},
	}}
	if result, err := MailMerge(t.Context(), args); err != nil || result.Written != messageCount || readCount != messageCount || byteCount < messageCount*20*1024 {
		t.Fatalf("the merge: %+v, %v, %d read, %d bytes", result, err, readCount, byteCount)
	}
}

// Mail that can't come over: a message past the bound, one that came in and was never filed, and a waiting send of a
// device the destination doesn't know, are left out by name and the rest comes over; a merge that may leave nothing
// out refuses each before it writes.
func TestMailMergeNamesWhatStaysBehind(t *testing.T) {
	for name, item := range map[string]struct {
		change func(mailbox *mailMergeTestMailbox, target *mailMergeTestDestination, args *MailMergeArgs)
		behind string
		// what the destination holds in the end
		messageCount int
	}{
		"a message past the bound": {behind: "Large", messageCount: 3, change: func(mailbox *mailMergeTestMailbox, target *mailMergeTestDestination, args *MailMergeArgs) {
			mailbox.depositMessage(testMailIngestMessage("Large", strings.Repeat("a line of a large message\r\n", 4096)))
			mailbox.ingest(mailbox.ingestor(nil))
			args.Settings = DefaultMailMergeSettings()
			args.Settings.DepositMaxByteCount = 32 * 1024
		}},
		"never filed": {behind: StorageMergeBehindUnfiledMail, messageCount: 3, change: func(mailbox *mailMergeTestMailbox, target *mailMergeTestDestination, args *MailMergeArgs) {
			mailbox.depositMessage(testMailIngestMessage("Late", "body"))
			// one that an erasure names is gone, whoever may vouch for it, and one with its key too where somebody can
			for _, erased := range []struct{ unchecked, slotGone bool }{{unchecked: false, slotGone: false}, {unchecked: false, slotGone: true}, {unchecked: true, slotGone: true}} {
				deposit := mailbox.depositMessage(testMailIngestMessage("Erased", "body"))
				deposit.slotGone = erased.slotGone
				mailbox.repo.erase(NewId(), mailErasureNote([]mailErasedMessage{{Month: mailbox.month, MessageId: deposit.id}}, nil))
				mailbox.repo.erasures[len(mailbox.repo.erasures)-1].Unchecked = erased.unchecked
			}
		}},
		"an unknown sender": {behind: StorageMergeBehindWaitingMail, messageCount: 3, change: func(mailbox *mailMergeTestMailbox, target *mailMergeTestDestination, args *MailMergeArgs) {
			target.senders = nil
		}},
	} {
		mailbox := newMailMergeTestMailbox(t)
		target, args := mailbox.merge()
		item.change(mailbox, target, args)
		whole := *args
		whole.LeaveBehind = false
		if _, err := MailMerge(t.Context(), &whole); !errors.Is(err, ErrStorageMergeRefused) || target.writeCount != 0 {
			t.Fatalf("%s: a merge that leaves nothing out: %v, %d writes", name, err, target.writeCount)
		}
		result, err := MailMerge(t.Context(), args)
		if err != nil || result.Behind != 1 || !slices.Equal(result.BehindNames, []string{item.behind}) {
			t.Fatalf("%s: %+v, %v", name, result, err)
		}
		target.ingest()
		if rows := mailMergeTestRows(t, target.world); len(rows) != item.messageCount {
			t.Fatalf("%s: %d rows", name, len(rows))
		}
		mailMergeTestCompare(t, args, 0, 1)
	}
}

// What is damaged or lost with no erasure naming it is no mail that is gone: a message, a saved login, flags, a deposit
// never filed, and a message whose row a broken index segment lost are left out by name and the rest comes over, so the
// comparing pass keeps the source from being freed; a merge that may leave nothing out refuses each. A send stays with
// the outcome that can't be read. A message whose key an erasure destroyed is gone.
func TestMailMergeNamesWhatCantBeRead(t *testing.T) {
	for name, item := range map[string]struct {
		change func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource)
		behind []string
		// what the destination holds in the end
		messageCount int
	}{
		"a message whose object is missing": {behind: []string{"First"}, messageCount: 2, change: func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource) {
			source.readErrs[MailMessagePath(mailbox.month, mailbox.ids[0])] = ErrEvsObjectMissing
		}},
		"a message that doesn't open": {behind: []string{"First"}, messageCount: 2, change: func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource) {
			source.readErrs[MailMessagePath(mailbox.month, mailbox.ids[0])] = &evsSlotKeyGoneError{}
		}},
		"a message that is refused": {behind: []string{"First"}, messageCount: 2, change: func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource) {
			source.readErrs[MailMessagePath(mailbox.month, mailbox.ids[0])] = ErrEvsEntryRefused
		}},
		"a message whose key is destroyed": {messageCount: 2, change: func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource) {
			source.readErrs[MailMessagePath(mailbox.month, mailbox.ids[0])] = ErrEvsErased
		}},
		"a broken index segment": {behind: []string{StorageMergeBehindUnfiledMail}, messageCount: 2, change: func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource) {
			path := MailIndexPath(mailbox.month, 0)
			segment := mailbox.store.file(path).content
			mailbox.store.put(path, segment[:len(segment)-1])
		}},
		"an index segment that doesn't open": {
			behind: []string{StorageMergeBehindUnfiledMail, StorageMergeBehindUnfiledMail, StorageMergeBehindUnfiledMail},
			change: func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource) {
				source.readErrs[MailIndexPath(mailbox.month, 0)] = ErrEvsSealInvalid
			},
		},
		"flags that don't open": {behind: []string{StorageMergeBehindMailFile}, messageCount: 3, change: func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource) {
			source.readErrs[MailFlagPath(mailbox.month, 0)] = ErrEvsSealInvalid
		}},
		"a saved login that doesn't open": {behind: []string{StorageMergeBehindSavedLogin}, messageCount: 3, change: func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource) {
			path := MailVaultPath(NewId())
			mailbox.store.put(path, []byte("a damaged login"))
			source.readErrs[path] = ErrEvsObjectMissing
		}},
		"an outcome that doesn't open": {behind: []string{StorageMergeBehindMailFile, StorageMergeBehindWaitingMail}, messageCount: 3, change: func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource) {
			path := mailShardedPath(mailOutcomeFamily, "waits")
			mailbox.store.put(path, []byte("sent already"))
			source.readErrs[path] = ErrEvsSealInvalid
		}},
		"a deposit that doesn't open": {behind: []string{StorageMergeBehindUnfiledMail}, messageCount: 3, change: func(mailbox *mailMergeTestMailbox, source *mailMergeTestSource) {
			mailbox.depositMessage(testMailIngestMessage("Late", "body")).slotGone = true
		}},
	} {
		mailbox := newMailMergeTestMailbox(t)
		target, args := mailbox.merge()
		source := args.Source.(*mailMergeTestSource)
		source.readErrs = map[string]error{}
		item.change(mailbox, source)
		if whole := *args; 0 < len(item.behind) {
			other, _ := mailbox.merge()
			whole.Destination, whole.LeaveBehind = other, false
			if _, err := MailMerge(t.Context(), &whole); !errors.Is(err, ErrStorageMergeRefused) {
				t.Fatalf("%s: a merge that leaves nothing out: %v", name, err)
			}
		}
		result, err := MailMerge(t.Context(), args)
		if err != nil || result.Behind != len(item.behind) || !slices.Equal(result.BehindNames, item.behind) {
			t.Fatalf("%s: %+v, %v", name, result, err)
		}
		target.ingest()
		if rows := mailMergeTestRows(t, target.world); len(rows) != item.messageCount {
			t.Fatalf("%s: %d rows", name, len(rows))
		}
		if left := mailMergeTestCompare(t, args, 0, len(item.behind)); !slices.Equal(left.BehindNames, item.behind) {
			t.Fatalf("%s: the comparing pass: %+v", name, left)
		}
	}
}

// A damaged copy in the source is nothing left behind where the destination holds the message and the file.
func TestMailMergeNamesNoDamageTheDestinationMakesGood(t *testing.T) {
	mailbox := newMailMergeTestMailbox(t)
	target, args := mailbox.merge()
	if _, err := MailMerge(t.Context(), args); err != nil {
		t.Fatal(err)
	}
	target.ingest()
	source := args.Source.(*mailMergeTestSource)
	source.readErrs = map[string]error{
		MailMessagePath(mailbox.month, mailbox.ids[0]): ErrEvsObjectMissing,
		MailReverseAliasKeyPath():                      ErrEvsSealInvalid,
		MailIndexPath(mailbox.month, 0):                ErrEvsSealInvalid,
	}
	if result, err := MailMerge(t.Context(), args); err != nil || result.Written != 0 || result.Behind != 0 {
		t.Fatalf("the rerun: %+v, %v", result, err)
	}
	mailMergeTestCompare(t, args, 0, 0)
}

// Files both sides hold keep the destination's, whatever the source's say.
func TestMailMergeKeepsTheDestinationsFiles(t *testing.T) {
	mailbox := newMailMergeTestMailbox(t)
	target, args := mailbox.merge()
	target.world.store.put(MailForwardPath, []byte("the destination's forwarding"))
	result, err := MailMerge(context.Background(), args)
	if err != nil || result.Written != len(mailbox.ids)+len(mailbox.files)-1 || result.Kept != 1 {
		t.Fatalf("the merge: %+v, %v", result, err)
	}
	if file := target.world.store.file(MailForwardPath); string(file.content) != "the destination's forwarding" {
		t.Fatalf("forwarding: %q", file.content)
	}
	target.ingest()
	mailMergeTestCompare(t, args, 0, 0)
}

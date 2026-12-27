//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a receiver reads again of a block set as it moves.

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"
)

// A mailbox's vault store that notes each decision read from evs.
type mailBlockReadsTestStore struct {
	*mailVaultEvsStore
	stateLock sync.Mutex
	paths     []string
}

// The store's read, its path noted.
func (self *mailBlockReadsTestStore) Read(ctx context.Context, path string, maxByteCount int) ([]byte, uint64, error) {
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.paths = append(self.paths, path)
	}()
	return self.mailVaultEvsStore.Read(ctx, path, maxByteCount)
}

// The paths read since the last call, sorted.
func (self *mailBlockReadsTestStore) taken() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	paths := self.paths
	self.paths = nil
	slices.Sort(paths)
	return paths
}

// A receiver reads again only the decisions a push touched: reading each of 5,000 blocks for every message that lands
// would leave it behind the newest block set for minutes. What a book's caller changes stays that book's, and a device
// whose consent ended holds none.
func TestMailBlockBookReadsOnlyWhatMoved(t *testing.T) {
	ctx := context.Background()
	phoneWriter := newEvsTestWriter(t)
	laptopWriter := phoneWriter.otherWriter(t, "block laptop")
	clock := &mailTestClock{now: time.UnixMilli(1793923200000)}
	authority := newMailVaultTestAuthority(testMailVaultDeviceId, testMailVaultOwnerId)
	authority.set(testMailVaultOtherId, testMailVaultOwnerId, true)
	open := func(repo *EvsRepo, sidecarId Id) (*MailVault, *mailBlockReadsTestStore) {
		store := &mailBlockReadsTestStore{mailVaultEvsStore: &mailVaultEvsStore{mailEvsStore: newMailEvsStore(repo, nil, nil)}}
		return newMailVault(store, testMailVaultOwnerId, sidecarId, authority, clock, nil, DefaultMailVaultSettings()), store
	}
	phone, _ := open(phoneWriter.repo, testMailVaultDeviceId)
	laptop, reads := open(laptopWriter.repo, testMailVaultOtherId)
	decision := func(address string) *mailBlockDecision {
		sender := mailBlockSender{Kind: "address", Value: address}
		phoneWriter.server.know(sender.path())
		return &mailBlockDecision{
			Card:   MailBlockCard{Key: sender.key(), Name: address, Kind: "other", Decision: "block"},
			Sender: sender, Batch: NewId(), Device: testMailVaultDeviceId, Finished: 1, State: "blocked",
		}
	}
	save := func(records ...*mailBlockDecision) {
		t.Helper()
		book, err := phone.blockBook(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, record := range records {
			if held := book.decisions[record.Card.Key]; held != nil {
				record.version = held.version
			}
		}
		if err := book.save(ctx, records, false); err != nil {
			t.Fatal(err)
		}
	}
	first, second, third, fourth := decision("one@shop.example"), decision("two@shop.example"), decision("three@shop.example"), decision("four@shop.example")
	check := func(what string, count int, want ...*mailBlockDecision) *mailBlockBook {
		t.Helper()
		book, err := laptop.blockBook(ctx)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		paths := []string{}
		for _, record := range want {
			paths = append(paths, record.Sender.path())
		}
		slices.Sort(paths)
		if taken := reads.taken(); !slices.Equal(taken, paths) || len(book.decisions) != count {
			t.Fatalf("%s: read %v of %d decisions, want %v of %d", what, taken, len(book.decisions), paths, count)
		}
		return book
	}
	check("before the first", 0)
	save(first, second, third)
	book := check("the first look", 3, first, second, third)
	book.decisions[first.Card.Key].State = "changed by its caller"
	check("nothing pushed", 3)
	if _, err := phoneWriter.write(t, "i/202611/0", []byte("a message landed")); err != nil {
		t.Fatal(err)
	}
	if state := check("a message landed", 3).decisions[first.Card.Key].State; state != "blocked" {
		t.Errorf("a caller's change of its own book shows in the next: %s", state)
	}
	unblocked := *second
	unblocked.State, unblocked.Unblocked = "unblocked", 2
	save(&unblocked, fourth)
	if state := check("one decision changed and one new", 4, second, fourth).decisions[second.Card.Key].State; state != "unblocked" {
		t.Errorf("the changed decision reads %s", state)
	}
	if err := phone.store.Remove(ctx, third.Sender.path(), third.version); err != nil {
		t.Fatal(err)
	}
	check("one decision removed", 3)
	authority.set(testMailVaultOtherId, testMailVaultOwnerId, false)
	if _, err := laptop.blockBook(ctx); !errors.Is(err, ErrMailVaultNotConsented) {
		t.Fatalf("a device whose consent ended opened the decisions: %v", err)
	}
	authority.set(testMailVaultOtherId, testMailVaultOwnerId, true)
	check("consent given again", 3, first, second, fourth)
}

// A Done's own device read back each decision it had just written, thousands where a mailbox's whole set was filed. It
// keeps what it wrote, and reads only what another device wrote before or after it.
func TestMailBlockBookKeepsWhatItsDeviceWrote(t *testing.T) {
	ctx := context.Background()
	phoneWriter := newEvsTestWriter(t)
	laptopWriter := phoneWriter.otherWriter(t, "block laptop")
	clock := &mailTestClock{now: time.UnixMilli(1793923200000)}
	authority := newMailVaultTestAuthority(testMailVaultDeviceId, testMailVaultOwnerId)
	authority.set(testMailVaultOtherId, testMailVaultOwnerId, true)
	open := func(repo *EvsRepo, sidecarId Id) (*MailVault, *mailBlockReadsTestStore) {
		store := &mailBlockReadsTestStore{mailVaultEvsStore: &mailVaultEvsStore{mailEvsStore: newMailEvsStore(repo, nil, nil)}}
		return newMailVault(store, testMailVaultOwnerId, sidecarId, authority, clock, nil, DefaultMailVaultSettings()), store
	}
	phone, phoneReads := open(phoneWriter.repo, testMailVaultDeviceId)
	laptop, laptopReads := open(laptopWriter.repo, testMailVaultOtherId)
	decision := func(address string) *mailBlockDecision {
		sender := mailBlockSender{Kind: "address", Value: address}
		phoneWriter.server.know(sender.path())
		return &mailBlockDecision{
			Card:   MailBlockCard{Key: sender.key(), Name: address, Kind: "other", Decision: "block"},
			Sender: sender, Batch: NewId(), Device: testMailVaultDeviceId, Finished: 1, State: "blocked",
		}
	}
	// what device reads of the decisions as it looks, and how each stands
	look := func(what string, device *MailVault, reads *mailBlockReadsTestStore, states map[*mailBlockDecision]string, want ...*mailBlockDecision) *mailBlockBook {
		t.Helper()
		reads.taken()
		book, err := device.blockBook(ctx)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		paths := []string{}
		for _, record := range want {
			paths = append(paths, record.Sender.path())
		}
		slices.Sort(paths)
		if taken := reads.taken(); !slices.Equal(taken, paths) {
			t.Fatalf("%s: read %v, want %v", what, taken, paths)
		}
		if len(book.decisions) != len(states) {
			t.Fatalf("%s: %d decisions, want %d", what, len(book.decisions), len(states))
		}
		for record, state := range states {
			if held := book.decisions[record.Card.Key]; held == nil || held.State != state {
				t.Fatalf("%s: %s reads %+v, want %s", what, record.Card.Name, held, state)
			}
		}
		return book
	}
	// each change on what the device's own look shows, so its version is the one that stands
	change := func(book *mailBlockBook, state string, records ...*mailBlockDecision) {
		t.Helper()
		changed := []*mailBlockDecision{}
		for _, record := range records {
			next := *record
			next.State = state
			if held := book.decisions[record.Card.Key]; held != nil {
				next.version = held.version
			}
			changed = append(changed, &next)
		}
		if err := book.save(ctx, changed, false); err != nil {
			t.Fatal(err)
		}
		// the caller's own, which it may change afterward
		for _, record := range changed {
			record.State = "changed by its caller"
		}
	}
	first, second, third, fourth := decision("one@shop.example"), decision("two@shop.example"), decision("three@shop.example"), decision("four@shop.example")
	change(look("before the first", phone, phoneReads, nil), "blocked", first)
	book := look("the first look, with no mark to ask from", phone, phoneReads, map[*mailBlockDecision]string{first: "blocked"}, first)
	change(book, "blocked", second, third)
	change(book, "unblocked", first)
	book = look("two pushes of its own", phone, phoneReads, map[*mailBlockDecision]string{first: "unblocked", second: "blocked", third: "blocked"})
	change(book, "later", second)
	other := look("the other device's first look", laptop, laptopReads,
		map[*mailBlockDecision]string{first: "unblocked", second: "later", third: "blocked"}, first, second, third)
	change(other, "unblocked", second)
	change(other, "blocked", fourth)
	book = look("the other device's pushes after its own", phone, phoneReads,
		map[*mailBlockDecision]string{first: "unblocked", second: "unblocked", third: "blocked", fourth: "blocked"}, second, fourth)
	change(look("the other device's own", laptop, laptopReads,
		map[*mailBlockDecision]string{first: "unblocked", second: "unblocked", third: "blocked", fourth: "blocked"}), "later", third)
	change(book, "later", fourth)
	look("one of its own after the other device's", phone, phoneReads,
		map[*mailBlockDecision]string{first: "unblocked", second: "unblocked", third: "later", fourth: "later"}, third)
}

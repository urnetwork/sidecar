//go:build !ios_extension && !sidecar_http && !js

package sidecar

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

// With 5,000 blocks a receiver read each of them again for every message that landed, and stood behind the newest block
// set for minutes. It reads again only the decisions a push touched. What a book's caller changes stays that book's,
// and a device whose consent ended holds none.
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

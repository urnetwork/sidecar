//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// A full copy that holds what the storage in use doesn't have (storage_copy_ahead.go) loses nothing by a pass.

package sidecar

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"google.golang.org/protobuf/proto"
)

// The pushes of a ref, by the seed each version was made from.
type storageCopyTestRef struct {
	repoId Id
	refId  Id
	seeds  []string
}

func newStorageCopyTestRef(name string, count int) *storageCopyTestRef {
	ref := &storageCopyTestRef{repoId: testConfigId("a copied repo " + name), refId: testConfigId("a copied ref of " + name)}
	return ref.goesOn("a push", count)
}

// The same history with count more pushes.
func (self *storageCopyTestRef) goesOn(seed string, count int) *storageCopyTestRef {
	next := &storageCopyTestRef{repoId: self.repoId, refId: self.refId, seeds: slices.Clone(self.seeds)}
	for range count {
		next.seeds = append(next.seeds, fmt.Sprintf("%s %d", seed, len(next.seeds)+1))
	}
	return next
}

// The history as far as version.
func (self *storageCopyTestRef) until(version int) *storageCopyTestRef {
	return &storageCopyTestRef{repoId: self.repoId, refId: self.refId, seeds: slices.Clone(self.seeds[:version])}
}

func (self *storageCopyTestRef) key() string {
	return EvsKeyId(self.repoId) + "/" + EvsKeyId(self.refId)
}

// The window entries of versions first to last. where is where the store put their bytes.
func (self *storageCopyTestRef) window(first int, last int, where uint32) []byte {
	window := []byte{}
	for _, seed := range self.seeds[first-1 : last] {
		pushId, statement := sha256.Sum256([]byte("push "+seed)), sha256.Sum256([]byte("statement "+seed))
		entry := &EvsWindowEntry{PushId: Id(pushId[:16]), StatementPrefix: [16]byte(statement[:16]), Place: &protocol.EvsPlace{Minute: where, Length: 64}}
		window = append(window, entry.Encode()...)
	}
	return window
}

func (self *storageCopyTestRef) head(t *testing.T, windowCount int, where uint32) string {
	t.Helper()
	chain := EvsChainStart(self.repoId, self.refId)
	for _, seed := range self.seeds {
		pushId := sha256.Sum256([]byte("push " + seed))
		chain = EvsChainNext(chain, Id(pushId[:16]), sha256.Sum256([]byte("statement "+seed)))
	}
	version := len(self.seeds)
	return storageCopyTestMessage(t, &protocol.EvsHead{
		Version: uint64(version), Chain: chain[:], Window: self.window(max(1, version+1-windowCount), version, where),
	})
}

func (self *storageCopyTestRef) logPage(t *testing.T, number int) string {
	t.Helper()
	return storageCopyTestMessage(t, &protocol.EvsLogPage{
		Page: uint64(number), Window: self.window(max(1, 64*number), 64*number+63, 9),
	})
}

func storageCopyTestMessage(t *testing.T, message proto.Message) string {
	t.Helper()
	content, err := proto.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

func TestAFullCopyAheadOfTheStorageLosesNothing(t *testing.T) {
	short, long, gone := newStorageCopyTestRef("one", 10), newStorageCopyTestRef("three", 70), newStorageCopyTestRef("two", 5)
	contents := storageCopyTestContents()
	for _, ref := range []*storageCopyTestRef{short, long, gone} {
		contents["head/"+ref.key()] = ref.head(t, 64, 1)
	}
	disk, first := newStorageCopyTestDisk(t), newStorageCopyTestSource(contents)
	// what every later day has: more pushes on each history, and the repo that the log deleted no more
	nextDay := func() *storageCopyTestSource {
		next := storageCopyTestNextDay(first)
		delete(next.contents, "head/"+gone.key())
		next.contents["head/"+short.key()] = short.goesOn("a later push", 7).head(t, 64, 2)
		next.contents["head/"+long.key()] = long.goesOn("a later push", 3).head(t, 64, 2)
		return next
	}
	far := long.goesOn("a later push", 300)
	farKey := "log/" + long.key() + fmt.Sprintf("/%020d", 1)
	// the page of version 70 is in a container after some other bytes
	packed := func(next *storageCopyTestSource, page string) {
		containerId := testConfigId("a container")
		next.contents["pack/"+EvsKeyId(long.repoId)+"/"+EvsKeyId(containerId)] = "other records" + page + "and more"
		next.contents["pidx/"+long.key()+"/00000000000000000001-"+EvsKeyId(containerId)] = storageCopyTestMessage(t, &protocol.EvsPidxEntry{
			ContainerKind: protocol.EvsContainerKind_EVS_CONTAINER_PACK, ContainerId: containerId.Bytes(), FirstVersion: 1, LastVersion: 200,
			LogPages: []*protocol.EvsPidxLogPage{
				{Page: 0, Offset: 0, Length: 5}, {Page: 1, Offset: uint64(len("other records")), Length: uint32(len(page))},
			},
		})
	}
	for name, test := range map[string]struct {
		change func(next *storageCopyTestSource)
		ahead  bool
	}{
		"each history goes on": {change: func(next *storageCopyTestSource) {}, ahead: false},
		"the same heads":       {change: func(next *storageCopyTestSource) { next.contents["head/"+short.key()] = contents["head/"+short.key()] }, ahead: false},
		"a ref ends before the copy's": {change: func(next *storageCopyTestSource) {
			next.contents["head/"+short.key()] = short.until(9).head(t, 64, 2)
		}, ahead: true},
		"a ref has another push at the copy's end": {change: func(next *storageCopyTestSource) {
			next.contents["head/"+short.key()] = short.until(9).goesOn("another push", 1).head(t, 64, 2)
		}, ahead: true},
		"a ref went another way and further": {change: func(next *storageCopyTestSource) {
			next.contents["head/"+short.key()] = short.until(8).goesOn("another push", 20).head(t, 64, 2)
		}, ahead: true},
		"a ref is gone": {change: func(next *storageCopyTestSource) { delete(next.contents, "head/"+short.key()) }, ahead: true},
		"a repo is gone": {change: func(next *storageCopyTestSource) {
			delete(next.contents, EvsRepoObjectKeyPrefix+EvsKeyId(short.repoId))
		}, ahead: true},
		"far on, with the page": {change: func(next *storageCopyTestSource) {
			next.contents["head/"+long.key()], next.contents[farKey] = far.head(t, 64, 2), far.logPage(t, 1)
		}, ahead: false},
		"far on, with the page in a container": {change: func(next *storageCopyTestSource) {
			next.contents["head/"+long.key()] = far.head(t, 64, 2)
			packed(next, far.logPage(t, 1))
		}, ahead: false},
		"far on another way": {change: func(next *storageCopyTestSource) {
			other := long.until(69).goesOn("another push", 300)
			next.contents["head/"+long.key()], next.contents[farKey] = other.head(t, 64, 2), other.logPage(t, 1)
		}, ahead: true},
		"far on another way, in a container": {change: func(next *storageCopyTestSource) {
			other := long.until(69).goesOn("another push", 300)
			next.contents["head/"+long.key()] = other.head(t, 64, 2)
			packed(next, other.logPage(t, 1))
		}, ahead: true},
		"far on, and nothing says how": {change: func(next *storageCopyTestSource) { next.contents["head/"+long.key()] = far.head(t, 64, 2) }, ahead: true},
	} {
		disk.directory = t.TempDir()
		copied := disk.open()
		if _, err := copied.pass(t.Context(), first, storageCopyTestStands, nil); err != nil {
			t.Fatal(err)
		}
		next := nextDay()
		test.change(next)
		_, err := copied.pass(t.Context(), next, storageCopyTestStands, nil)
		state, stateErr := copied.state(t.Context())
		if stateErr != nil {
			t.Fatal(stateErr)
		}
		if !test.ahead {
			if err != nil || state.Ahead {
				t.Errorf("%s: %v, ahead %t", name, err, state.Ahead)
			} else {
				disk.is(name, copied, next)
			}
			disk.close(copied)
			continue
		}
		if !errors.Is(err, ErrStorageCopyAhead) || !state.Ahead || !equalConfigAdoptionPin(state.pin(), first.tip) {
			t.Errorf("%s: %v, %+v", name, err, state)
		}
		if held := disk.contents(copied); !maps.Equal(held, first.contents) {
			t.Errorf("%s: the copy changed: %q", name, slices.Sorted(maps.Keys(held)))
		}
		// the same question keeps a copy that nobody names any more
		if err := copied.ahead(t.Context(), next, state, storageCopyTestStands); !errors.Is(err, ErrStorageCopyAhead) {
			t.Errorf("%s: a copy to delete: %v", name, err)
		}
		// once the storage has it all, the copy goes on
		whole := nextDay()
		if _, err := copied.pass(t.Context(), whole, storageCopyTestStands, nil); err != nil {
			t.Errorf("%s, and then all of it: %v", name, err)
		} else {
			disk.is(name+", and then all of it", copied, whole)
		}
		if state, err := copied.state(t.Context()); err != nil || state.Ahead {
			t.Errorf("%s, and then all of it: %+v %v", name, state, err)
		}
		disk.close(copied)
	}
}

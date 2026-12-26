//go:build !js && !ios && !android && !sdk_mobile_bind && !windows && !sidecar_http && !ios_extension

// File links of a page (socket_share_page.go), on the share tests' network and clock: the same uses, end and network rule
// as on a phone, with the files in memory and nothing on a disk or in the store.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

type testPageShares struct {
	*testShareFixture
	page *SidecarPageFileShares
	// each share that has ended, once nothing of it is left
	ended chan string
}

func newTestPageShares(t *testing.T, maxByteCount int64) *testPageShares {
	t.Helper()
	fixture := &testPageShares{testShareFixture: newTestShareFixture(t), ended: make(chan string, 64)}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	fixture.page = newSidecarPageFileShares(ctx, testNetworkId, fixture.backend, maxByteCount, fixture.clock, NewNoopLogger())
	fixture.page.shares.shares.dialerSidecarId = fixture.net.dialerSidecarId
	fixture.page.shares.shares.ended = func(token string) { fixture.ended <- token }
	return fixture
}

func (self *testPageShares) add(uses uint32) (*SidecarFileShare, *ShareLink) {
	self.t.Helper()
	share, err := self.page.Add(context.Background(), "../a b.pdf", testShareContent, uses, time.Hour)
	if err != nil {
		self.t.Fatal(err)
	}
	link, err := ParseShareLink(share.Link)
	if err != nil {
		self.t.Fatal(err)
	}
	return share, link
}

func (self *testPageShares) heldByteCount() int64 {
	self.page.files.stateLock.Lock()
	defer self.page.files.stateLock.Unlock()
	return self.page.files.heldByteSize
}

func TestPageShareServesFromMemoryUntilItEnds(t *testing.T) {
	size := int64(len(testShareContent))
	fixture := newTestPageShares(t, 2*size)
	share, link := fixture.add(1)
	statuses, err := fixture.page.List()
	if err != nil || len(statuses) != 1 || statuses[0].Path != "/"+share.Token+"/a b.pdf" || statuses[0].RemainingCount != 1 || !statuses[0].Serving {
		t.Fatalf("the list: %+v, %v", statuses, err)
	}
	if fixture.record(share.Token) != nil {
		t.Error("a page's share has a record")
	}
	part := NewSharePagePart(link)
	var last int64
	if err := fixture.page.Get(context.Background(), link, part, func(byteCount int64, of int64) { last = byteCount }); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(part.Content(), testShareContent) || last != size {
		t.Errorf("got %d bytes, %d told", len(part.Content()), last)
	}
	// its only use is done, which ends it and lets go of the file
	if token := testSocketAwait(t, fixture.ended, "end of the share"); token != share.Token || fixture.heldByteCount() != 0 {
		t.Fatal("the file stays in memory after the last use")
	}
	if err := fixture.page.Remove(share.Token); !errors.Is(err, ErrShareNone) {
		t.Errorf("a remove after its end: %v", err)
	}
}

// A get that ended on the way goes on from what it has, under the same use.
func TestPageShareGetGoesOnFromItsPart(t *testing.T) {
	fixture := newTestPageShares(t, 1<<20)
	_, link := fixture.add(1)
	part := NewSharePagePart(link)
	half := len(testShareContent) / 2
	part.content = append([]byte(nil), testShareContent[:half]...)
	var first int64 = -1
	if err := fixture.page.Get(context.Background(), link, part, func(byteCount int64, of int64) {
		if first < 0 {
			first = byteCount
		}
	}); err != nil {
		t.Fatal(err)
	}
	if first != int64(half) || !bytes.Equal(part.Content(), testShareContent) {
		t.Errorf("it began at %d of %d, and has %d bytes", first, half, len(part.Content()))
	}
	other := *link
	other.Token = encodeShareToken(make([]byte, socketShareGetIdByteCount))
	if err := fixture.page.Get(context.Background(), &other, part, nil); !errors.Is(err, ErrShareLink) {
		t.Errorf("another link into the same part: %v", err)
	}
}

func TestPageShareHasABoundOfMemory(t *testing.T) {
	size := int64(len(testShareContent))
	fixture := newTestPageShares(t, size)
	share, _ := fixture.add(0)
	if _, err := fixture.page.Add(context.Background(), "b", []byte{1}, 1, time.Hour); !errors.Is(err, ErrShareTooLarge) {
		t.Errorf("a file over the bound: %v", err)
	}
	if err := fixture.page.Remove(share.Token); err != nil || fixture.heldByteCount() != 0 {
		t.Errorf("a remove: %v, %d bytes held", err, fixture.heldByteCount())
	}

	small := newTestPageShares(t, size-1)
	small.page.files.maxByteCount = size
	_, link := small.add(0)
	small.page.files.maxByteCount = size - 1
	part := NewSharePagePart(link)
	if err := small.page.Get(context.Background(), link, part, nil); !errors.Is(err, ErrShareTooLarge) || len(part.Content()) != 0 {
		t.Errorf("a get over the bound: %v, %d bytes", err, len(part.Content()))
	}
}

func TestPageShareClosedServesNothing(t *testing.T) {
	fixture := newTestPageShares(t, 1<<20)
	share, link := fixture.add(0)
	fixture.page.Close()
	if fixture.heldByteCount() != 0 || fixture.net.listening(socketShareNamePrefix+share.Token) {
		t.Error("a closed page still serves")
	}
	if _, err := fixture.page.Add(context.Background(), "b", []byte{1}, 1, time.Hour); !errors.Is(err, ErrSocketUnavailable) {
		t.Errorf("an add after the close: %v", err)
	}
	other := *link
	other.NetworkLabel = "bcdefghijk"
	if err := fixture.page.Get(context.Background(), &other, NewSharePagePart(link), nil); !errors.Is(err, ErrShareOtherNetwork) {
		t.Errorf("another network's link: %v", err)
	}
}

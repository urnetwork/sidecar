//go:build !ios_extension

package sidecar

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/iotest"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

func TestStorageMigrationRefInventoryRejectsIncompletePages(t *testing.T) {
	first := &protocol.EvsHeadSummary{RefId: (Id{1}).Bytes(), Version: 1, Chain: make([]byte, 32)}
	second := &protocol.EvsHeadSummary{RefId: (Id{2}).Bytes(), Version: 2, Chain: make([]byte, 32)}
	cases := []struct {
		name string
		next string
		all  bool
		refs []*protocol.EvsHeadSummary
	}{
		{name: "old holder", all: true, refs: []*protocol.EvsHeadSummary{first}},
		{name: "duplicate", next: EvsMigrationRefsEnd, all: true, refs: []*protocol.EvsHeadSummary{first, first}},
		{name: "past cursor", next: evsUrlId(Id{1}), refs: []*protocol.EvsHeadSummary{second}},
		{name: "skipped after full page", next: evsUrlId(Id{3}), refs: []*protocol.EvsHeadSummary{first, second}},
		{name: "excess count", next: EvsMigrationRefsEnd, all: true, refs: []*protocol.EvsHeadSummary{first, second, second}},
		{name: "inconsistent end", next: EvsMigrationRefsEnd, refs: []*protocol.EvsHeadSummary{first}},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			client := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if test.next != "" {
					writer.Header().Set(EvsMigrationRefsNextHeader, test.next)
				}
				body, err := proto.Marshal(&protocol.EvsRefsReply{Format: 1, All: test.all, Refs: test.refs})
				if err != nil {
					t.Error(err)
					return
				}
				writer.Write(body)
			}), newEvsTestStore(t)).client
			client.settings.MigrationRefPageCount = 2
			mirror, err := newEvsMigrationMirror(client, evsTestId("inventory repo"), evsTestId("inventory move"), DefaultEvsMirrorSettings())
			if err != nil {
				t.Fatal(err)
			}
			err = mirror.visitMigrationRefs(t.Context(), func(EvsMirrorRef) error {
				t.Error("accepted a row from an invalid page")
				return nil
			})
			if !errors.Is(err, ErrEvsReplyInvalid) {
				t.Fatalf("invalid inventory yielded %v", err)
			}
		})
	}
}

func TestStorageMigrationRefInventoryRejectsAmbiguousWireRows(t *testing.T) {
	row, err := proto.Marshal(&protocol.EvsHeadSummary{RefId: (Id{1}).Bytes(), Version: 1, Chain: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	// A second version still fits within the maximum length of one row.
	row = append(row, 0x10, 2)
	for _, body := range [][]byte{
		{0x08, 1, 0x08, 2},
		{0x20, 0, 0x20, 1},
		{0x20, 2},
		append([]byte{0x1a, byte(len(row))}, row...),
	} {
		if err := checkMigrationRefsWire(body, 1); !errors.Is(err, ErrEvsReplyInvalid) {
			t.Fatalf("accepted an ambiguous page: %x, %v", body, err)
		}
	}
}

func TestStorageMigrationRefInventoryBoundsRefusals(t *testing.T) {
	moved, err := proto.Marshal(&protocol.EvsRefusalReply{
		Code: protocol.EvsRefusalCode_EVS_REFUSAL_MOVED, MovedTo: protocol.EvsStoreMode_EVS_STORE_ISLAND,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Each 0x2a,0 is one empty EvsRefusalReply.paths row. Even the prefix ending exactly at the cap
	// is a valid protobuf, and carries MOVED if decoded by a general-purpose reader.
	withPaths := append(bytes.Clone(moved), bytes.Repeat([]byte{0x2a, 0}, evsMigrationRefsReplyMaxByteCount)...)
	overflow := protowire.AppendVarint([]byte{0x10}, 1<<32+uint64(protocol.EvsRefusalCode_EVS_REFUSAL_MOVED))
	for _, test := range []struct {
		name        string
		body        []byte
		maxBytes    int64
		declared    int64
		interrupt   bool
		wantInvalid bool
		wantMoved   bool
	}{
		{name: "complete", body: moved, maxBytes: int64(len(moved)), wantMoved: true},
		{name: "oversize", body: withPaths, wantInvalid: true},
		{name: "lower client bound", body: withPaths, maxBytes: int64(len(moved)), wantInvalid: true},
		{name: "interrupted", body: moved, interrupt: true, wantInvalid: true},
		{name: "short content", body: moved, declared: int64(len(moved) + 1), wantInvalid: true},
		{name: "paths on refs", body: withPaths[:len(moved)+2]},
		{name: "oversized code", body: overflow},
		{name: "repeated code", body: append(bytes.Clone(moved), moved...)},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := newEvsTestClient(t, http.NotFoundHandler(), newEvsTestStore(t)).client
			if test.maxBytes != 0 {
				client.settings.ReplyMaxByteCount = test.maxBytes
			}
			observed := 0
			input := bytes.NewReader(test.body)
			var body io.Reader = input
			if test.interrupt {
				body = io.MultiReader(input, iotest.ErrReader(io.ErrUnexpectedEOF))
			}
			client.http.setEndpoint(StorageEndpoint{
				Url: "https://evs.invalid", PeerAuthenticated: true,
				observeStoreMove: func(error) { observed++ },
				Transport: evsTestRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusConflict, Body: io.NopCloser(body), ContentLength: test.declared,
					}, nil
				}),
			})
			mirror, err := newEvsMigrationMirror(client, evsTestId("refusal repo"), evsTestId("refusal move"), DefaultEvsMirrorSettings())
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = mirror.migrationRefsPage(t.Context(), "", 1)
			evs, ok := EvsErrorOf(err)
			if !ok || evs.Status != http.StatusConflict || len(evs.Paths) != 0 ||
				errors.Is(err, ErrEvsReplyInvalid) != test.wantInvalid {
				t.Fatalf("unexpected refusal: %#v, %v", evs, err)
			}
			if (evs.Code == protocol.EvsRefusalCode_EVS_REFUSAL_MOVED) != test.wantMoved ||
				(evs.MovedTo == protocol.EvsStoreMode_EVS_STORE_ISLAND) != test.wantMoved ||
				observed > 1 || (observed == 1) != test.wantMoved {
				t.Fatalf("incorrect move evidence: %#v, %d observations", evs, observed)
			}
			limit := min(client.settings.ReplyMaxByteCount, evsMigrationRefsReplyMaxByteCount)
			if got := int64(len(test.body) - input.Len()); got != min(limit+1, int64(len(test.body))) {
				t.Fatalf("read %d of %d bytes with limit %d", got, len(test.body), limit)
			}
			var failure storeTransportFailure
			transport := errors.As(err, &failure)
			if (test.interrupt || test.declared != 0) != transport || transport != errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("lost the transport cause: %v", err)
			}
		})
	}
	t.Run("ordinary listing keeps the general decoder", func(t *testing.T) {
		client := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writer.WriteHeader(http.StatusConflict)
			writer.Write(withPaths)
		}), newEvsTestStore(t)).client
		_, err := client.Repo(evsTestId("ordinary repo")).ListRefs(t.Context(), nil)
		evs, ok := EvsErrorOf(err)
		if !ok || evs.Code != protocol.EvsRefusalCode_EVS_REFUSAL_MOVED || len(evs.Paths) != evsMigrationRefsReplyMaxByteCount {
			t.Fatalf("ordinary refusal changed: %v", err)
		}
	})
}

func TestStorageMigrationRefInventoryPreservesRefusalSemantics(t *testing.T) {
	quota := &protocol.EvsQuotaRefusal{LimitKey: "data", Limit: 1 << 35, Used: 1 << 36, Upgrade: true}
	calls := 0
	test := newEvsTestClient(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		calls++
		reply := &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT, Quota: quota}
		status := http.StatusPaymentRequired
		switch calls {
		case 1:
			writer.WriteHeader(http.StatusUnauthorized)
			return
		case 2:
			reply = &protocol.EvsRefusalReply{Code: protocol.EvsRefusalCode_EVS_REFUSAL_UNAVAILABLE, RetryAfterMs: 300}
			status = http.StatusServiceUnavailable
		case 3:
			writer.Header().Set("Retry-After", "1")
			writer.WriteHeader(http.StatusTooManyRequests)
			writer.Write([]byte("rate limited"))
			return
		}
		data, err := proto.Marshal(reply)
		if err != nil {
			t.Error(err)
		}
		writer.WriteHeader(status)
		writer.Write(data)
	}), newEvsTestStore(t))
	mirror, err := newEvsMigrationMirror(test.client, evsTestId("quota repo"), evsTestId("quota move"), DefaultEvsMirrorSettings())
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = mirror.migrationRefsPage(t.Context(), "", 1)
	refusal, ok := EvsErrorOf(err)
	if !ok || refusal.Code != protocol.EvsRefusalCode_EVS_REFUSAL_QUOTA_PAYMENT || !proto.Equal(refusal.Quota, quota) {
		t.Fatalf("lost quota details: %#v, %v", refusal, err)
	}
	if waits := test.clock.waited(); calls != 4 || len(waits) != 2 || waits[0] != 300*time.Millisecond || waits[1] != time.Second {
		t.Fatalf("retry sequence: %d calls and %v waits", calls, waits)
	}
}

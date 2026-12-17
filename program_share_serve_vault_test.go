//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !sidecar_page && !ios_extension

// The share server's reads of the vault (PROG-M13-16): the active shares as their kind-60 heads, and a share's frozen
// .agentx from the session_blob pieces its body names (QD-1516), written here as PROG-M13-15's effect will write them.

package sidecar_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Writes content as count session_blob pieces of the vault naming digest as their part, each at its index, and lands
// them: their entry ids in order.
func testProgramSharePutPieces(t *testing.T, world *testStandingWorld, digest [sha256.Size]byte, pieces [][]byte, count int) [][]byte {
	t.Helper()
	ids := [][]byte{}
	refs := []*sidecar.RecordEntryRef{}
	for index, piece := range pieces {
		written, err := world.record.Writer().Append(&sidecar.RecordDraft{
			Kind: sidecar.RecordKindSessionBlob, Source: sidecar.RecordSourceObserved, NoSession: true,
			Body:        &protocol.SessionBlobBody{PartSha256: digest[:], Index: uint32(index), Count: uint32(count)},
			BodyContent: sidecar.BlobOf(piece),
		})
		if err != nil || len(written) != 1 {
			t.Fatalf("write a piece: %v, %v", written, err)
		}
		refs = append(refs, written...)
		ids = append(ids, written[0].EntryId.Bytes())
	}
	if err := world.record.Land(t.Context(), refs); err != nil {
		t.Fatal(err)
	}
	return ids
}

// A share's frozen file reads back whole from its pieces, through the active share CommunityShares answers, a piece at
// a time; and a body that names its pieces out of order, one too few, a piece twice, more than SharePieceMaxCount,
// another size or SHA-256, or pieces past SharePieceMaxByteCount, is not held whole.
func TestProgramShareServeFrozenFromVault(t *testing.T) {
	world := newTestStandingWorld(t)
	content := bytes.Repeat([]byte("frozen agentx bytes, "), 1000)
	digest := sha256.Sum256(content)
	third := len(content) / 3
	pieces := [][]byte{content[:third], content[third : 2*third], content[2*third:]}
	ids := testProgramSharePutPieces(t, world, digest, pieces, len(pieces))
	host, err := sidecar.ProgramCommunityShareHost(world.records.memberId, sidecar.StorageStoreRef{Mode: sidecar.StorageModeNetwork}, nil)
	if err != nil {
		t.Fatal(err)
	}
	body := &protocol.ProgramShareBody{
		ShareId: sidecar.NewId().Bytes(), ProgramId: world.program.Id.Bytes(), Host: host, Piece: sidecar.ProgramSharePieceWhole,
		AgentxSha256: digest[:], AgentxSize: uint64(len(content)), BlobEntryIds: ids, Description: "Reviews files.", CreatedMillis: 1,
	}
	entryId := testCommunityPutShare(t, world, body)
	shares, err := world.store.CommunityShares(t.Context())
	if err != nil || len(shares.Shares) != 1 || shares.Shares[0].EntryId != entryId || !proto.Equal(shares.Shares[0].Body, body) {
		t.Fatalf("the active shares: %+v, %v", shares, err)
	}
	settings := sidecar.DefaultProgramSettings()
	frozen, err := world.store.ShareFrozen(t.Context(), shares.Shares[0].Body, settings)
	if err != nil {
		t.Fatal(err)
	}
	read, err := io.ReadAll(frozen.Open())
	if err != nil || !bytes.Equal(read, content) || frozen.Size() != int64(len(content)) {
		t.Fatalf("read %d bytes, %v", len(read), err)
	}

	refused := func(label string, mutate func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings)) {
		t.Helper()
		changed := proto.Clone(body).(*protocol.ProgramShareBody)
		changedSettings := sidecar.DefaultProgramSettings()
		mutate(changed, changedSettings)
		if _, err := world.store.ShareFrozen(t.Context(), changed, changedSettings); !errors.Is(err, sidecar.ErrProgramShareFrozenUnavailable) {
			t.Errorf("%s: %v", label, err)
		}
	}
	refused("out of order", func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings) {
		body.BlobEntryIds = [][]byte{ids[1], ids[0], ids[2]}
	})
	refused("one too few", func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings) {
		body.BlobEntryIds = ids[:2]
	})
	refused("a piece twice", func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings) {
		body.BlobEntryIds = [][]byte{ids[0], ids[0], ids[2]}
	})
	refused("an entry no piece's", func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings) {
		body.BlobEntryIds = [][]byte{ids[0], ids[1], entryId.Bytes()}
	})
	refused("more pieces than the bound", func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings) {
		settings.SharePieceMaxCount = 2
	})
	refused("pieces past the byte bound", func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings) {
		settings.SharePieceMaxByteCount = int64(third - 1)
	})
	refused("another size", func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings) {
		body.AgentxSize += 1
	})
	refused("another SHA-256", func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings) {
		other := sha256.Sum256([]byte("another file"))
		body.AgentxSha256 = other[:]
	})
	refused("no pieces", func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings) {
		body.BlobEntryIds = nil
	})

	// pieces written for another file are not this one's, though their bytes are
	otherDigest := sha256.Sum256([]byte("another file"))
	otherIds := testProgramSharePutPieces(t, world, otherDigest, pieces, len(pieces))
	refused("pieces of another part", func(body *protocol.ProgramShareBody, settings *sidecar.ProgramSettings) {
		body.BlobEntryIds = otherIds
	})

	// a revocation leaves no active share
	revocation := proto.Clone(body).(*protocol.ProgramShareBody)
	revocation.Replaces = entryId.Bytes()
	revocation.RevokedMillis = 2
	testCommunityPutShare(t, world, revocation)
	if shares, err := world.store.CommunityShares(t.Context()); err != nil || len(shares.Shares) != 0 {
		t.Errorf("after the revocation: %+v, %v", shares, err)
	}
}

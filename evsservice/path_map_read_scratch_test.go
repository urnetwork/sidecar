package evsservice

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestPathMapScratchStreamsAndAuthenticatesItsExactBytes(t *testing.T) {
	raw := bytes.Repeat([]byte("opaque fixture map bytes"), pathMapScratchChunkSize/8)
	object := func(size int64) *sidecar.BlobObject {
		return &sidecar.BlobObject{ByteCount: size, Body: io.NopCloser(bytes.NewReader(raw))}
	}
	if part, _, err := spoolPathMapPart(spoolPlace{directory: t.TempDir()}, object(int64(len(raw)-1)), sidecar.NewEvsPathMapHasher()); !errors.Is(err, sidecar.ErrEvsPushInvalid) {
		if part != nil {
			part.close()
		}
		t.Fatalf("a part longer than its header: %v", err)
	}
	hasher := sidecar.NewEvsPathMapHasher()
	part, digest, err := spoolPathMapPart(spoolPlace{directory: t.TempDir()}, object(int64(len(raw))), hasher)
	if err != nil {
		t.Fatal(err)
	}
	defer part.close()
	if digest != sha256.Sum256(raw) || !bytes.Equal(hasher.Sum(), digest[:]) || hasher.PartCount() != 1 {
		t.Fatal("spooling changed the exact map hash")
	}
	for _, offset := range []int64{int64(len(raw) - 97), 2*pathMapScratchChunkSize - 16, 0} {
		var held [64]byte
		if _, err := part.ReadAt(held[:], offset); err != nil || !bytes.Equal(held[:], raw[offset:offset+64]) {
			t.Fatalf("read across the scratch file at %d: %v", offset, err)
		}
	}
	var corrupt [1]byte
	offset := int64(len(part.buffer)) + 9
	if _, err := part.spool.file.ReadAt(corrupt[:], offset); err != nil {
		t.Fatal(err)
	}
	corrupt[0] ^= 1
	if _, err := part.spool.file.WriteAt(corrupt[:], offset); err != nil {
		t.Fatal(err)
	}
	if _, err := part.ReadAt(corrupt[:], pathMapScratchChunkSize); err == nil {
		t.Fatal("an altered scratch chunk returned path-map bytes")
	}
}

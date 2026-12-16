package bridge

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"runtime"
	"testing"

	"google.golang.org/protobuf/proto"
)

// Builds the full original transcript independently of the production framing helper.
func signedTranscriptDigestOracle(purpose string, signedType SignedType, body []byte) []byte {
	var typeBytes [4]byte
	binary.BigEndian.PutUint32(typeBytes[:], uint32(signedType))
	return bytes.Join([][]byte{
		[]byte("urnetwork-sidecar-v1/"),
		[]byte(purpose),
		{0},
		typeBytes[:],
		body,
	}, nil)
}

// Keeps the exact original signed bytes, digest and caller's input ownership.
func TestSignedBytesSha256PreservesOriginalTranscript(t *testing.T) {
	// Two encodings of version 1, followed by an unknown length-delimited field.
	rawHeader := []byte{
		0x10, 0x01,
		0x10, 0x81, 0x00,
		0xd2, 0x0f, 0x04, 0x00, 0xff, 0x00, 0x03,
	}
	decoded := &ProjectionHeader{}
	if err := proto.Unmarshal(rawHeader, decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.GetVersion() != 1 || len(decoded.ProtoReflect().GetUnknown()) == 0 {
		t.Fatal("the original fixture lost its version or unknown field")
	}
	reencoded, err := proto.Marshal(decoded)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(rawHeader, reencoded) {
		t.Fatal("reserializing the header kept the original wire bytes")
	}

	for _, test := range []struct {
		name       string
		purpose    string
		signedType SignedType
		body       []byte
	}{
		{name: "nil body", purpose: SignedPurposeAuthority, signedType: SignedType_SIGNED_PROJECTION_HEADER},
		{name: "empty body", purpose: SignedPurposeAuthority, signedType: SignedType_SIGNED_PROJECTION_HEADER, body: []byte{}},
		{name: "original header", purpose: SignedPurposeAuthority, signedType: SignedType_SIGNED_PROJECTION_HEADER, body: rawHeader},
		{name: "unusual framing", purpose: string(bytes.Repeat([]byte{'p', 0, 0xff}, 32)), signedType: SignedType(-1), body: rawHeader},
	} {
		originalBody := bytes.Clone(test.body)
		want := signedTranscriptDigestOracle(test.purpose, test.signedType, test.body)
		got := SignedBytes(test.purpose, test.signedType, test.body)
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: signed bytes %x, want %x", test.name, got, want)
		}
		wantDigest := sha256.Sum256(want)
		if digest := SignedBytesSha256(test.purpose, test.signedType, test.body); digest != wantDigest {
			t.Fatalf("%s: digest %x, want %x", test.name, digest, wantDigest)
		}
		got[len(got)-1] ^= 1
		if !bytes.Equal(test.body, originalBody) {
			t.Fatalf("%s: changing the returned transcript changed the original body", test.name)
		}
	}
}

// Hashes a body in place: a statement's id costs no copy of its body, where building the whole transcript first
// allocated the body's size again on every call (§11.15's working set). The bound is the plan's 4 KiB per call,
// far under the 4 MiB body a copy would show.
func TestSignedBytesSha256CopiesNoBody(t *testing.T) {
	body := make([]byte, 4*1024*1024)
	body[0], body[len(body)-1] = 0x10, 0xff
	const purpose = SignedPurposeAuthority
	const signedType = SignedType_SIGNED_PROJECTION_HEADER
	want := sha256.Sum256(signedTranscriptDigestOracle(purpose, signedType, body))
	runCount := 8
	maxByteCountPerRun := uint64(4096)

	var digest [sha256.Size]byte
	var before runtime.MemStats
	var after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range runCount {
		digest = SignedBytesSha256(purpose, signedType, body)
	}
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(body)

	if digest != want {
		t.Fatalf("digest %x, want %x", digest, want)
	}
	if byteCountPerRun := (after.TotalAlloc - before.TotalAlloc) / uint64(runCount); maxByteCountPerRun < byteCountPerRun {
		t.Fatalf("hashing a %d-byte body allocated %d bytes a call, over %d", len(body), byteCountPerRun, maxByteCountPerRun)
	}
}

// Measures the digest's allocations with original message storage owned by its caller.
func BenchmarkSignedBytesSha256Memory(b *testing.B) {
	for _, size := range []struct {
		name      string
		byteCount int
	}{
		{name: "64KiB", byteCount: 64 * 1024},
		{name: "8MiB", byteCount: 8 * 1024 * 1024},
	} {
		b.Run(size.name, func(b *testing.B) {
			body := make([]byte, size.byteCount)
			body[0], body[len(body)-1] = 0x10, 0xff
			const purpose = SignedPurposeAuthority
			const signedType = SignedType_SIGNED_PROJECTION_HEADER
			want := sha256.Sum256(signedTranscriptDigestOracle(purpose, signedType, body))
			if digest := SignedBytesSha256(purpose, signedType, body); digest != want {
				b.Fatalf("digest %x, want %x", digest, want)
			}
			b.ReportAllocs()
			b.SetBytes(int64(size.byteCount))
			var digest [sha256.Size]byte
			for b.Loop() {
				digest = SignedBytesSha256(purpose, signedType, body)
			}
			if digest != want {
				b.Fatalf("final digest %x, want %x", digest, want)
			}
			runtime.KeepAlive(body)
		})
	}
}

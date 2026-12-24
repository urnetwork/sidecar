package f2

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"testing"

	"golang.org/x/crypto/chacha20"
)

// The nonce Z2 names for a record: the IV XOR (0^32 || high).
func testNonce(iv []byte, high uint64) []byte {
	nonce := append([]byte{}, iv...)
	var highOctets [8]byte
	binary.BigEndian.PutUint64(highOctets[:], high)
	for i := range 8 {
		nonce[4+i] ^= highOctets[i]
	}
	return nonce
}

// AES-128-GCM's keystream for a record, from crypto/cipher: the sealing of zeros, less its tag.
func testGcmKeystream(t *testing.T, key []byte, nonce []byte, length int) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	sealed := aead.Seal(nil, nonce, make([]byte, length), nil)
	return sealed[:length]
}

func testChachaKeystream(t *testing.T, key []byte, nonce []byte, length int) []byte {
	t.Helper()
	stream, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	if err != nil {
		t.Fatal(err)
	}
	stream.SetCounter(1)
	out := make([]byte, length)
	stream.XORKeyStream(out, out)
	return out
}

// Records of several lengths and sequence numbers under one key, so the shared first rounds are reused
// across blocks and records, a record past 256 blocks among them, whose counter's third octet changes:
// every keystream octet is crypto/cipher's.
func TestAesCtrMatchesCryptoGcm(t *testing.T) {
	key := testOctets(13, 16)
	iv := testOctets(14, 12)
	records := []struct {
		high   uint64
		length int
	}{{0, 1}, {0, 16}, {1, 17}, {2, 300}, {7, 4800}, {1 << 40, 33}, {0xffffffffffffffff, 64}}
	evaluator := NewEvaluator()
	stream := NewAesCtr(evaluator, InputOctets(evaluator, key), InputOctets(evaluator, iv))
	blocks := 0
	for _, record := range records {
		start := evaluator.InputCount
		got := OctetValues(stream.Record(evaluator, record.high, record.length))
		want := testGcmKeystream(t, key, testNonce(iv, record.high), record.length)
		if string(got) != string(want) {
			t.Fatalf("record at %d of %d octets differs from crypto/cipher's keystream", record.high, record.length)
		}
		count := (record.length + 15) / 16
		blocks += count
		t.Logf("record at %d, %d blocks: %d witness bits", record.high, count, evaluator.InputCount-start)
	}
	if err := evaluator.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d blocks in %d witness bits with the schedule and the inputs, %.0f a block", blocks, evaluator.InputCount, float64(evaluator.InputCount)/float64(blocks))
	if 1280*blocks <= evaluator.InputCount-28*8 {
		t.Fatal("sharing the first two rounds saved nothing")
	}
}

// The same over a TLS 1.2 IV, a salt and 8 public zero octets, at explicit nonces.
func TestAesCtrMatchesCryptoGcmUnderASalt(t *testing.T) {
	key := testOctets(15, 16)
	salt := testOctets(16, 4)
	iv := append(append([]byte{}, salt...), make([]byte, 8)...)
	evaluator := NewEvaluator()
	ivOctets := append(InputOctets(evaluator, salt), PublicOctets(make([]byte, 8))...)
	stream := NewAesCtr(evaluator, InputOctets(evaluator, key), ivOctets)
	for _, high := range []uint64{1, 2, 0x0102030405060708} {
		got := OctetValues(stream.Record(evaluator, high, 100))
		if string(got) != string(testGcmKeystream(t, key, testNonce(iv, high), 100)) {
			t.Fatalf("explicit nonce %x differs", high)
		}
	}
	if err := evaluator.Err(); err != nil {
		t.Fatal(err)
	}
}

// ChaCha20's keystream against golang.org/x/crypto/chacha20 from block counter 1, across records.
func TestChachaCtrMatchesXCryptoChacha20(t *testing.T) {
	key := testOctets(17, 32)
	iv := testOctets(18, 12)
	evaluator := NewEvaluator()
	stream := NewChachaCtr(evaluator, InputOctets(evaluator, key), InputOctets(evaluator, iv))
	blocks := 0
	for _, record := range []struct {
		high   uint64
		length int
	}{{0, 1}, {0, 64}, {1, 65}, {2, 1000}, {9, 2240}} {
		got := OctetValues(stream.Record(evaluator, record.high, record.length))
		if string(got) != string(testChachaKeystream(t, key, testNonce(iv, record.high), record.length)) {
			t.Fatalf("record at %d of %d octets differs", record.high, record.length)
		}
		blocks += (record.length + 63) / 64
	}
	if err := evaluator.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d ChaCha20 blocks in %d witness bits with the inputs, %.0f a block", blocks, evaluator.InputCount, float64(evaluator.InputCount)/float64(blocks))
}

// Lies in a record's AES keystream are refused, the shared rounds' included.
func TestAesCtrRefusesLies(t *testing.T) {
	key := testOctets(19, 16)
	iv := testOctets(20, 12)
	want := testGcmKeystream(t, key, testNonce(iv, 3), 40)
	wantNext := testGcmKeystream(t, key, testNonce(iv, 4), 20)
	testLiesRefused(t, func(builder Builder) {
		stream := NewAesCtr(builder, InputOctets(builder, key), InputOctets(builder, iv))
		AssertOctetsEqual(builder, stream.Record(builder, 3, 40), want)
		AssertOctetsEqual(builder, stream.Record(builder, 4, 20), wantNext)
	}, 300)
}

// Lies in a record's ChaCha20 keystream are refused.
func TestChachaCtrRefusesLies(t *testing.T) {
	key := testOctets(21, 32)
	iv := testOctets(22, 12)
	want := testChachaKeystream(t, key, testNonce(iv, 5), 100)
	testLiesRefused(t, func(builder Builder) {
		stream := NewChachaCtr(builder, InputOctets(builder, key), InputOctets(builder, iv))
		AssertOctetsEqual(builder, stream.Record(builder, 5, 100), want)
	}, 300)
}

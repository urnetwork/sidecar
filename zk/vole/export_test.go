package vole

import (
	"io"
	"math/rand/v2"
	"testing"
)

// The only place the prover's randomness is replaced: a fixed ChaCha8 stream, so a test can compare a proof's bytes
// across builds (native, purego, arm64 under qemu, wasm). Test data only.
func setRandomSourceForTest(t testing.TB, seed byte) {
	old := randomSource
	var key [32]byte
	key[0] = seed
	randomSource = rand.NewChaCha8(key)
	t.Cleanup(func() { randomSource = old })
}

var _ io.Reader = rand.NewChaCha8([32]byte{})

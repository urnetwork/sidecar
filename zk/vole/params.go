package vole

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime"

	"golang.org/x/sys/cpu"
)

// The parameters of format 1 (owner decision 1214, the lead's 1215): 16 trees of 2^8 leaves, so k·τ = 128 and Δ has
// λ = 128 bits, FAEST-128f's shape. The two parameter sets differ only in the PRG that expands a leaf: AES-128 in counter
// mode, FAEST's, natively where the CPU has AES instructions, and ChaCha12 where it has none (wasm, some older arm64
// phones), since software AES is slow there and Go's runs on tables.
const (
	format = 1

	treeDepth = 8
	treeCount = 16
	leafCount = 1 << treeDepth

	// Positions of the VOLE a chunk holds: 4,096 octets of each vector.
	chunkBits   = 1 << 15
	chunkOctets = chunkBits / 8

	// The QuickSilver mask's positions, then the two masks of the VOLE check's hashes.
	maskBits      = 128
	hashMaskBits  = 256
	tailBits      = maskBits + hashMaskBits
	lengthQuantum = 1024
)

const (
	// The largest part any build proves or accepts. TestTheSoundnessBoundsHoldForTheLargestPart checks the bounds of
	// SECURITY.md here.
	WitnessBitLimit = 1 << 25
	ConstraintLimit = 1 << 26
)

type prgKind uint8

const (
	prgAes prgKind = iota + 1
	prgChacha12
)

// A parameter set of format 1. Compare by pointer.
type Params struct {
	id   byte
	prg  prgKind
	name string
	// Bits of Δ that come from the transcript: 128. Only the test build's weak set has fewer.
	deltaBits int
}

var (
	ParamsAes      = &Params{id: 1, prg: prgAes, name: "aes-128-ctr", deltaBits: 128}
	ParamsChacha12 = &Params{id: 2, prg: prgChacha12, name: "chacha12", deltaBits: 128}
)

// The sets a verifier can name. The test build adds its weak set here, and no other build can.
var paramsSets = []*Params{ParamsAes, ParamsChacha12}

func (self *Params) Id() byte {
	return self.id
}

func (self *Params) Name() string {
	return self.name
}

func ParamsFor(id byte) (*Params, error) {
	for _, params := range paramsSets {
		if params.id == id {
			return params, nil
		}
	}
	return nil, fmt.Errorf("vole: no parameter set %d", id)
}

// ParamsAes where this CPU runs AES in hardware and the build uses its instructions (not purego), else ParamsChacha12.
func DefaultParams() *Params {
	if !hardwareMul {
		// wasm, purego, or a CPU without a carryless multiply, which has no AES instructions either
		return ParamsChacha12
	}
	switch runtime.GOARCH {
	case "amd64":
		if cpu.X86.HasAES {
			return ParamsAes
		}
	case "arm64":
		if cpu.ARM64.HasAES {
			return ParamsAes
		}
	}
	return ParamsChacha12
}

// What format 1 is, as a fixed text: the layout of plan/PROOF-V2.md section 3 and the transcript of section 4 are
// named by it, and a change to either is a new format with a new text.
const formatText = "urnetwork vole format 1\n" +
	"vole-in-the-head with quicksilver over f2, non-interactive by fiat-shamir\n" +
	"field f2^128 mod x^128+x^7+x^2+x+1\n" +
	"trees 16 depth 8, ggm and leaf commitments by sha-256\n" +
	"parameter set 1 aes-128-ctr\n" +
	"parameter set 2 chacha12\n" +
	"vole check two shifted polynomial hashes over f2^128, masked\n" +
	"constraint batching two polynomial hashes over f2^128, combined by two keys\n" +
	"the circuit's calls bound in the last challenge\n" +
	"hash sha-256\n"

func FormatId() [32]byte {
	return sha256.Sum256([]byte(formatText))
}

var (
	// Prove: the witness fails a constraint. Nothing was written.
	ErrUnsatisfied = errors.New("vole: the witness does not satisfy the circuit")
	// Verify: not a proof of format 1 of this shape: version, parameter set, a reserved octet, a count or the length.
	ErrMalformed = errors.New("vole: malformed proof")
	// Verify: well formed, and it does not prove the claim.
	ErrRefused = errors.New("vole: the proof does not prove the claim")
	// Measure, Prove, Verify: a limit passed, found before the work.
	ErrTooLarge = errors.New("vole: past a size limit")
)

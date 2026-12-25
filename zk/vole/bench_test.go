package vole

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// Time and memory. Each benchmark reports ns a witness bit, and the process's peak: resident memory where /proc has it
// (VmHWM), and the Go runtime's memory from the system everywhere (wasm included). Run one benchmark a process for a
// peak of its own: -test.bench '^BenchmarkProveGateSized$' -test.benchtime 1x.

// About the prototype's measured load: 1.59 M witness bits.
func gateSizedLoad() *testLoad {
	return newTestLoad(64, 120, 4, 20)
}

func reportPeak(b *testing.B, witnessBitCount int) {
	b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/float64(witnessBitCount), "ns/witness-bit")
	b.ReportMetric(float64(witnessBitCount), "witness-bits")
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	b.ReportMetric(float64(stats.Sys)/(1<<20), "go-sys-MiB")
	if status, err := os.ReadFile("/proc/self/status"); err == nil {
		for _, line := range strings.Split(string(status), "\n") {
			if fields := strings.Fields(line); len(fields) == 3 && fields[0] == "VmHWM:" {
				kib, _ := strconv.Atoi(fields[1])
				b.ReportMetric(float64(kib)/1024, "peak-rss-MiB")
			}
		}
	}
}

// Where a prove benchmark leaves its proof for the verify benchmark of the same load, so that the verifier's process
// neither proves nor holds the proof (VOLE_PROOF_DIR; unset, the verify benchmark proves first, in memory).
func proofPath(name string) string {
	dir := os.Getenv("VOLE_PROOF_DIR")
	if dir == "" {
		return ""
	}
	return dir + "/" + name + ".proof"
}

// With VOLE_PROOF_DIR the proof goes to a file through a 64 KiB buffer, so the peak is Prove's own; without it, to memory.
func benchmarkProve(b *testing.B, name string, claim *Claim, settings *ProveSettings) {
	shape := measureForTest(b, claim)
	path := proofPath(name)
	var out bytes.Buffer
	if path == "" {
		out.Grow(int(shape.ProofByteCount()))
	}
	b.ResetTimer()
	for range b.N {
		var w io.Writer = &out
		var file *os.File
		var buffered *bufio.Writer
		if path != "" {
			var err error
			if file, err = os.Create(path); err != nil {
				b.Fatal(err)
			}
			buffered = bufio.NewWriterSize(file, 64<<10)
			w = buffered
		} else {
			out.Reset()
		}
		if err := Prove(context.Background(), settings, claim, w); err != nil {
			b.Fatal(err)
		}
		if file != nil {
			if err := errors.Join(buffered.Flush(), file.Close()); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(shape.ProofByteCount()), "proof-octets")
	reportPeak(b, shape.WitnessBitCount)
}

// With the prove benchmark's file the verifier reads its proof from disk, through a 64 KiB buffer, and the process's peak
// is Verify's own; without it the peak includes proving and the proof (reported as proved-here 1).
func benchmarkVerify(b *testing.B, name string, proverClaim *Claim, verifierClaim *Claim) {
	shape := measureForTest(b, verifierClaim)
	path := proofPath(name)
	var proof []byte
	provedHere := 0.0
	if path == "" {
		proof = proveForTest(b, DefaultProveSettings(), proverClaim)
		provedHere = 1
	} else if info, err := os.Stat(path); err != nil || info.Size() != shape.ProofByteCount() {
		b.Fatalf("no proof of this load at %s: run the prove benchmark first", path)
	}
	b.ResetTimer()
	for range b.N {
		var reader io.Reader
		if proof != nil {
			reader = bytes.NewReader(proof)
		} else {
			file, err := os.Open(path)
			if err != nil {
				b.Fatal(err)
			}
			reader = bufio.NewReaderSize(file, 64<<10)
			defer file.Close()
		}
		if err := Verify(context.Background(), DefaultVerifySettings(), verifierClaim, shape, reader); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	b.ReportMetric(provedHere, "proved-here")
	reportPeak(b, shape.WitnessBitCount)
}

func BenchmarkProveGateSized(b *testing.B) {
	load := gateSizedLoad()
	benchmarkProve(b, "gate-sized", load.claim(true), DefaultProveSettings())
}

func BenchmarkProveGateSizedStreaming(b *testing.B) {
	load := gateSizedLoad()
	settings := DefaultProveSettings()
	settings.RowMemoryMaxByteCount = 0
	benchmarkProve(b, "gate-sized-streaming", load.claim(true), settings)
}

func BenchmarkVerifyGateSized(b *testing.B) {
	load := gateSizedLoad()
	benchmarkVerify(b, "gate-sized", load.claim(true), load.claim(false))
}

// The largest part any build accepts, by a circuit that costs almost nothing itself.
func BenchmarkProveLargestPart(b *testing.B) {
	benchmarkProve(b, "largest", chainClaim(WitnessBitLimit, 1, true), DefaultProveSettings())
}

// The proof is about 64 MiB here.
func BenchmarkVerifyLargestPart(b *testing.B) {
	benchmarkVerify(b, "largest", chainClaim(WitnessBitLimit, 1, true), chainClaim(WitnessBitLimit, 1, false))
}

// The leaf expansion alone, per parameter set: half of the work.
func BenchmarkExpansion(b *testing.B) {
	for _, params := range []*Params{ParamsAes, ParamsChacha12} {
		b.Run(params.name, func(b *testing.B) {
			var iv [16]byte
			gen := newGenerator(params.prg, &iv, 32*chunkOctets, 0)
			for i := range treeCount {
				for j := range leafCount {
					gen.seeds[i][j] = &[16]byte{byte(i), byte(j)}
				}
			}
			b.SetBytes(int64(treeCount * leafCount * 32 * chunkOctets))
			b.ResetTimer()
			for range b.N {
				gen.reset()
				for !gen.done() {
					gen.next(true)
				}
			}
		})
	}
}

// One ordinary mail as proof-circuits counts it (PROOF-V2.md section 12): three parts of about 624 k, 105 k and 1.39 M
// witness bits at about one constraint a bit, here as test loads of those sizes (SHA-256 compressions, with AES blocks
// for the middle one), proven or verified one after another.
func ordinaryMailLoads() []*testLoad {
	return []*testLoad{newTestLoad(27, 0, 0, 41), newTestLoad(4, 10, 0, 42), newTestLoad(61, 0, 0, 43)}
}

func BenchmarkProveOrdinaryMail(b *testing.B) {
	loads := ordinaryMailLoads()
	witnessBitCount := 0
	for _, load := range loads {
		witnessBitCount += measureForTest(b, load.claim(false)).WitnessBitCount
	}
	b.ResetTimer()
	for range b.N {
		for i, load := range loads {
			var out bytes.Buffer
			if err := Prove(context.Background(), DefaultProveSettings(), load.claim(true), &out); err != nil {
				b.Fatal(err)
			}
			if path := proofPath(fmt.Sprintf("mail-%d", i)); path != "" {
				if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
					b.Fatal(err)
				}
			}
		}
	}
	b.StopTimer()
	reportPeak(b, witnessBitCount)
}

func BenchmarkVerifyOrdinaryMail(b *testing.B) {
	loads := ordinaryMailLoads()
	witnessBitCount := 0
	proofs := make([][]byte, len(loads))
	for i, load := range loads {
		witnessBitCount += measureForTest(b, load.claim(false)).WitnessBitCount
		if path := proofPath(fmt.Sprintf("mail-%d", i)); path != "" {
			var err error
			if proofs[i], err = os.ReadFile(path); err != nil {
				b.Fatalf("no proof at %s: run the prove benchmark first", path)
			}
		} else {
			proofs[i] = proveForTest(b, DefaultProveSettings(), load.claim(true))
		}
	}
	b.ResetTimer()
	for range b.N {
		for i, load := range loads {
			// one pass, the counts from the head, as the edge verifies
			if err := Verify(context.Background(), DefaultVerifySettings(), load.claim(false), nil, bytes.NewReader(proofs[i])); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.StopTimer()
	reportPeak(b, witnessBitCount)
}

// The largest part the edge accepts (proof-edge: WitnessBitMaxCount = min(2^24, declared octets / 2)): past the
// default row memory, so the prover expands its leaves again for each step, as at the package's own limit.
const edgeLargestWitnessBitCount = 1 << 24

func BenchmarkProveEdgeLargestPart(b *testing.B) {
	benchmarkProve(b, "edge-largest", chainClaim(edgeLargestWitnessBitCount, 1, true), DefaultProveSettings())
}

func BenchmarkVerifyEdgeLargestPart(b *testing.B) {
	benchmarkVerify(b, "edge-largest", chainClaim(edgeLargestWitnessBitCount, 1, true), chainClaim(edgeLargestWitnessBitCount, 1, false))
}

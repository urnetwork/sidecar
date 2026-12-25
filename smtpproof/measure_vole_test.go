// The measured runs of the new method (decision 1214) by message size: each message sent the whole way, the
// sidecar's prover, the edge's gate and a test MX, every part really proven and checked under vole. Then each part
// is proven again alone on one worker, for its CPU seconds and its peak heap. Phone figures are calculated from
// those with plan/PHONE-PROVER.md's C1 ratios, and say so. SMTPPROOF_MEASURE_OUT names a file the table is written to.

//go:build unix

package smtpproof

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/zk/vole"
)

// A part as the prover asked for its proof.
type testMeasuredPart struct {
	statement *partStatement
	witness   *partWitness
	proof     []byte
}

// A vole proof system that keeps each part it proves.
type testMeasuringProofs struct {
	*testCountedProofs
	stateLock sync.Mutex
	parts     []*testMeasuredPart
}

func (self *testMeasuringProofs) provePart(ctx context.Context, statement *partStatement, witness *partWitness) ([]byte, error) {
	proof, err := self.testCountedProofs.provePart(ctx, statement, witness)
	if err == nil {
		self.stateLock.Lock()
		self.parts = append(self.parts, &testMeasuredPart{statement: statement, witness: witness, proof: proof})
		self.stateLock.Unlock()
	}
	return proof, err
}

// The process's CPU time so far, user and system.
func testMeasureCpuTime(t *testing.T) time.Duration {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

// The heap's live objects, sampled every 2 ms until stop is called, which returns the largest seen.
func testPeakHeap() (stop func() uint64) {
	sample := []metrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	done := make(chan struct{})
	peak := make(chan uint64)
	go func() {
		largest := uint64(0)
		ticker := time.NewTicker(2 * time.Millisecond)
		defer ticker.Stop()
		for {
			metrics.Read(sample)
			largest = max(largest, sample[0].Value.Uint64())
			select {
			case <-done:
				peak <- largest
				return
			case <-ticker.C:
			}
		}
	}()
	return func() uint64 {
		close(done)
		return <-peak
	}
}

// A message of about size octets of body, prose lines under a plain header block.
func testSizedMail(size int) *testHonestMail {
	return &testHonestMail{
		name: fmt.Sprintf("%d KB", size/1000),
		message: func(bool) string {
			return "From: Alice <alice@" + testHonestDomain + ">\nTo: <bob@shopping.example>\nSubject: sized\nMessage-ID: <" + testAssembleRelationId + ">\nDate: Sun, 08 Nov 2026 12:00:00 +0000\n\n" + testProse(size/48)
		},
	}
}

// One measured send.
type testMeasuredSend struct {
	leg, mode, size       string
	messageBytes          uint64
	parts, witnessBits    int
	proofBytes            int
	proveWall, verifyWall time.Duration
	sendCpu               time.Duration
	proveCpuOneWorker     time.Duration
	largestPartCpu        time.Duration
	largestPartBits       int
	peakHeap              uint64
	// the largest part once more on one worker, with no columns kept between vole's steps, as a phone short
	// of memory would prove it
	lowMemoryCpu  time.Duration
	lowMemoryHeap uint64
}

// Proves part alone with settings, returning its CPU time and the heap's peak.
func testMeasurePartAlone(t *testing.T, name string, settings *vole.ProveSettings, part *testMeasuredPart) (time.Duration, uint64) {
	runtime.GC()
	stop := testPeakHeap()
	before := testMeasureCpuTime(t)
	var again bytes.Buffer
	if _, err := provePartF2(context.Background(), settings, part.statement, part.witness, &again); err != nil {
		t.Fatalf("%s: part %d again: %v", name, part.statement.index, err)
	}
	cpu := testMeasureCpuTime(t) - before
	return cpu, stop()
}

// A measurement, not a check: run on demand with SMTPPROOF_MEASURE_SIZES=1, in pieces that fit a run's time, e.g.
// -run 'TestMeasureMailBySize/tls13_aes/DATA'. Each piece logs its row; the whole run logs the table.
func TestMeasureMailBySize(t *testing.T) {
	if os.Getenv("SMTPPROOF_MEASURE_SIZES") == "" {
		t.Skip("a measurement, run on demand: SMTPPROOF_MEASURE_SIZES=1")
	}
	testNeedCircuits(t)
	proofs := testVoleProofs()
	type run struct {
		mode  uint32
		name  string
		sizes []int
	}
	runs := []run{
		{partModeData, "DATA", []int{1000, 10000, 30000, 100000}},
		{partModeBdat, "BDAT", []int{1000, 100000}},
	}
	measured := []*testMeasuredSend{}
	for _, leg := range testTlsLegs() {
		for _, r := range runs {
			for _, size := range r.sizes {
				mail := testSizedMail(size)
				t.Run(leg.name+"/"+r.name+"/"+mail.name, func(t *testing.T) {
					name := fmt.Sprintf("%s, %s, %s", leg.name, r.name, mail.name)
					counting := &testMeasuringProofs{testCountedProofs: &testCountedProofs{prover: proofs, verifier: proofs}}
					settings := DefaultProverSettings()
					settings.ForceData = r.mode == partModeData
					job := mail.job(t, r.mode)
					cpuBefore := testMeasureCpuTime(t)
					send := testRunSendWith(t, leg, testMxDefaults(), settings, job, counting, counting.testCountedProofs)
					sendCpu := testMeasureCpuTime(t) - cpuBefore
					if send.err != nil || send.result == nil || !send.result.Accepted {
						t.Fatalf("%s: not sent: %+v, %v (edge: %v)", name, send.result, send.err, send.edge.failure())
					}
					m := &testMeasuredSend{
						leg: leg.name, mode: r.name, size: mail.name,
						messageBytes: job.Preamble.MessageByteCount, parts: len(counting.parts), proofBytes: counting.bytes,
						proveWall: counting.proving, verifyWall: counting.verifying, sendCpu: sendCpu,
					}
					// each part again, alone, on one worker
					one := vole.DefaultProveSettings()
					one.Workers = 1
					var largest *testMeasuredPart
					for _, part := range counting.parts {
						bits := int(binary.LittleEndian.Uint32(part.proof[testVolePartWitnessBits:]))
						m.witnessBits += bits
						cpu, heap := testMeasurePartAlone(t, name, one, part)
						m.peakHeap = max(m.peakHeap, heap)
						m.proveCpuOneWorker += cpu
						if m.largestPartBits < bits {
							m.largestPartBits, m.largestPartCpu, largest = bits, cpu, part
						}
					}
					if largest != nil {
						low := vole.DefaultProveSettings()
						low.Workers = 1
						low.RowMemoryMaxByteCount = 0
						m.lowMemoryCpu, m.lowMemoryHeap = testMeasurePartAlone(t, name, low, largest)
					}
					measured = append(measured, m)
					t.Logf("%s: %d message octets, %d parts, %d witness bits, %d proof octets; proven in %s and checked in %s (wall, in the send); %s CPU for the whole send; %s CPU proving on one worker, the largest part %d bits in %s; peak heap %d MB; the largest part with no columns kept %s, peak heap %d MB",
						name, m.messageBytes, m.parts, m.witnessBits, m.proofBytes, m.proveWall.Round(time.Millisecond), m.verifyWall.Round(time.Millisecond), m.sendCpu.Round(time.Millisecond), m.proveCpuOneWorker.Round(time.Millisecond), m.largestPartBits, m.largestPartCpu.Round(time.Millisecond), m.peakHeap>>20, m.lowMemoryCpu.Round(time.Millisecond), m.lowMemoryHeap>>20)
				})
			}
		}
	}
	table := testMeasureTable(measured)
	t.Log("\n" + table)
	if out := os.Getenv("SMTPPROOF_MEASURE_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(table), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// PHONE-PROVER.md C1, against one core of this machine (taken as 2 times slower than an M1's): a recent iPhone about
// an M1 core, a Pixel 6a 1.6 times slower than an M1, the oldest Android phones the apps support 5 to 8 times.
// Calculated, not measured on a phone.
var testPhoneFactors = []struct {
	name string
	low  float64
	high float64
}{
	{"recent iPhone", 0.5, 0.5},
	{"Pixel 6a class", 0.8, 0.8},
	{"oldest supported Android", 2.5, 4},
}

func testMeasureTable(measured []*testMeasuredSend) string {
	text := &strings.Builder{}
	fmt.Fprintf(text, "| Leg | Mode | Body | Message octets | Parts | Witness bits | Proof octets | Prove, wall in the send | Check, wall | CPU, one worker | Largest part | Peak heap | Largest part, no columns kept |")
	for _, phone := range testPhoneFactors {
		fmt.Fprintf(text, " %s (calculated) |", phone.name)
	}
	fmt.Fprintf(text, "\n|%s\n", strings.Repeat("---|", 13+len(testPhoneFactors)))
	for _, m := range measured {
		fmt.Fprintf(text, "| %s | %s | %s | %d | %d | %d | %d | %s | %s | %s | %d bits, %s | %d MB | %s, %d MB |", m.leg, m.mode, m.size, m.messageBytes, m.parts, m.witnessBits, m.proofBytes,
			m.proveWall.Round(10*time.Millisecond), m.verifyWall.Round(10*time.Millisecond), m.proveCpuOneWorker.Round(10*time.Millisecond), m.largestPartBits, m.largestPartCpu.Round(10*time.Millisecond), m.peakHeap>>20,
			m.lowMemoryCpu.Round(10*time.Millisecond), m.lowMemoryHeap>>20)
		for _, phone := range testPhoneFactors {
			low := time.Duration(float64(m.proveCpuOneWorker) * phone.low).Round(100 * time.Millisecond)
			high := time.Duration(float64(m.proveCpuOneWorker) * phone.high).Round(100 * time.Millisecond)
			if low == high {
				fmt.Fprintf(text, " %s |", low)
			} else {
				fmt.Fprintf(text, " %s to %s |", low, high)
			}
		}
		fmt.Fprintln(text)
	}
	return text.String()
}

//go:build !js

// The probe on a planted pair (§22.5's heap probe): a copy that streams 64 MiB through a 32 KiB buffer passes under
// §11.15's 4 MiB, and one that buffers the whole stream fails, each in a stopped-world child of its own; and a child
// that measures nothing, or one case twice, fails its parent.

package heapprobe

import (
	"crypto/sha256"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"
)

// 16 times §11.15's working set, the bound the planted pair is held to.
const testStreamByteCount = 64 * 1024 * 1024

// §11.15's working set (owner decisions 814 and 815).
const testWorkingSetByteCount = 4 * 1024 * 1024

// The streaming copy's one buffer.
const testBufferByteCount = 32 * 1024

// How often the streaming copy forces a sample.
const testSampleEveryByteCount = 1024 * 1024

// byteCount bytes of a fixed pattern, made as they are read, so the source holds none of them.
type testPatternSource struct {
	remaining int64
	state     uint64
}

func (self *testPatternSource) Read(p []byte) (int, error) {
	if self.remaining == 0 {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), self.remaining))
	for index := range n {
		// a linear congruential step: synthetic bytes, made without allocating
		self.state = self.state*6364136223846793005 + 1442695040888963407
		p[index] = byte(self.state >> 56)
	}
	self.remaining -= int64(n)
	return n, nil
}

// The stream hashed through one buffer, a sample forced each MiB.
func testStreamingCopy(t *testing.T) func() {
	return func() {
		source := &testPatternSource{remaining: testStreamByteCount}
		hash := sha256.New()
		buffer := make([]byte, testBufferByteCount)
		copied := int64(0)
		sinceSample := 0
		for {
			n, err := source.Read(buffer)
			hash.Write(buffer[:n])
			copied += int64(n)
			sinceSample += n
			if testSampleEveryByteCount <= sinceSample {
				Sample()
				sinceSample = 0
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if copied != testStreamByteCount || len(hash.Sum(nil)) != sha256.Size {
			t.Fatalf("copied %d bytes", copied)
		}
	}
}

// The stream read whole, then hashed: the bug a working-set test exists to catch.
func testBufferingCopy(t *testing.T) func() {
	return func() {
		body, err := io.ReadAll(&testPatternSource{remaining: testStreamByteCount})
		if err != nil {
			t.Fatal(err)
		}
		// where the whole stream is held
		Sample()
		sum := sha256.Sum256(body)
		runtime.KeepAlive(body)
		if len(body) != testStreamByteCount || sum == [sha256.Size]byte{} {
			t.Fatalf("read %d bytes", len(body))
		}
	}
}

func TestHeapProbePassesAStreamingCopy(t *testing.T) {
	Run(t, "streaming", testStreamingCopy(t), testWorkingSetByteCount)
}

// The planted buffering variant: its child fails past the bound, and its parent reads that failure.
func TestHeapProbeFailsABufferingCopy(t *testing.T) {
	result := run(t, "buffering", testBufferingCopy(t), testWorkingSetByteCount, DefaultSettings())
	if result == nil {
		// the child, whose t the measure failed
		return
	}
	if result.passed || !strings.Contains(result.output, overLimitMarker("buffering")) {
		t.Errorf("a copy holding %d bytes passed a limit of %d: %s\n%s", testStreamByteCount, testWorkingSetByteCount, result.reason, result.output)
	}
}

// A child that passes without measuring the case it was asked for, as one whose Run was renamed or skipped would,
// fails its parent.
func TestHeapProbeFailsAChildThatMeasuresNothing(t *testing.T) {
	if _, inChild := os.LookupEnv(childCaseEnv); inChild {
		// the child: this test reaches no Run of the case its parent asked for
		return
	}
	result := runChild(t, "absent")
	if result.passed || !strings.Contains(result.reason, "measured no case") {
		t.Errorf("a child that measured nothing: %v, %s\n%s", result.passed, result.reason, result.output)
	}
}

// Two cases of one name would share a child, the second's level holding what the first left, so the second fails.
func TestHeapProbeRefusesACaseMeasuredTwice(t *testing.T) {
	if _, inChild := os.LookupEnv(childCaseEnv); inChild {
		run(t, "twice", func() {}, testWorkingSetByteCount, DefaultSettings())
		run(t, "twice", func() {}, testWorkingSetByteCount, DefaultSettings())
		return
	}
	result := runChild(t, "twice")
	if result.passed || !strings.Contains(result.output, "measured twice") {
		t.Errorf("a case measured twice: %v, %s\n%s", result.passed, result.reason, result.output)
	}
}

// Sample outside a measure, as in every parent, takes no sample and starts none.
func TestHeapProbeSampleOutsideAMeasureDoesNothing(t *testing.T) {
	Sample()
	activeMeasure.stateLock.Lock()
	defer activeMeasure.stateLock.Unlock()
	if activeMeasure.measure != nil || len(activeMeasure.measuredNames) != 0 {
		t.Errorf("a sample outside a measure left %v and %v", activeMeasure.measure, activeMeasure.measuredNames)
	}
}

// A child runs exactly its parent's test: each level of the name quoted and anchored, so neither a prefix nor a
// character a pattern would read matches another test.
func TestHeapProbeChildPatternMatchesOneTest(t *testing.T) {
	cases := []struct {
		name string
		want string
	}{
		{name: "TestWorkingSet", want: "^TestWorkingSet$"},
		{name: "TestWorkingSet/large_(64_MiB)", want: `^TestWorkingSet$/^large_\(64_MiB\)$`},
	}
	for _, c := range cases {
		if pattern := exactTestPattern(c.name); pattern != c.want {
			t.Errorf("%s: %s, want %s", c.name, pattern, c.want)
		}
	}
}

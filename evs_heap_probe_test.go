//go:build !js

// The heap probe the evs working-set tests share (R-EVS-14; §11's evs working set row: never a whole file, segment or
// delta base over 1 MiB in RAM, and at most 4 MiB in the iOS app process; owner decisions 814 and 815). It reads the
// whole process's heap, so a test that uses it never calls t.Parallel.
//
// It measures in a child process whose collector stops the world (GODEBUG gcstoptheworld=2). A concurrent collector
// counts what the call allocates while it marks as held, so on a loaded machine the call's churn, not what it holds,
// decides the sample: the same code measured 2-3 MiB held and 10-30 MiB sampled. With the world stopped, the heap
// right after a collection is exactly what is live. A working-set test begins with
//
//	if evsHeapProbeInChild(t) {
//		return
//	}
//
// which, in the parent, runs the test again in such a child and takes its verdict; in the child it answers false and
// the test runs, evsHeapGrowthWhile then sampling exactly. The child holds one test's heap only, so its collections
// are short. A test of several measured cases begins with evsHeapProbeCaseInChild, which runs each in a child of that
// case's own. js has no processes to run, so the probe builds everywhere else.

package sidecar

import (
	"flag"
	"os"
	"os/exec"
	"runtime"
	"runtime/metrics"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// §11's evs working set in the iOS app process (§18.4).
const evsTestWorkingSetByteCount = 4 * 1024 * 1024

// Set in a working-set test's child, which runs under a stopped-world collector.
const evsHeapProbeChildEnv = "SIDECAR_EVS_HEAP_PROBE_CHILD"

// The case a child of evsHeapProbeCaseInChild's runs.
const evsHeapProbeCaseEnv = "SIDECAR_EVS_HEAP_PROBE_CASE"

// Set, to anything, to have each measure log how far its samples were clamped (evsHeapGrowthWhile). The child inherits
// it from the test's environment.
const evsHeapProbeDebugEnv = "SIDECAR_EVS_HEAP_PROBE_DEBUG"

// How long f runs between two samples. Each sample stops the world for a collection, so f runs only between them: a
// buffer f holds across a sample counts, and one it holds for less than this may not.
const evsHeapProbeSampleWait = time.Millisecond

// In the parent, runs the calling test again in a child whose collector stops the world, fails t with the child's
// output if the child fails, and answers true, so the caller returns at once; in the child, answers false. Call it
// first in a top-level working-set test, before anything the test sets up.
func evsHeapProbeInChild(t *testing.T) bool {
	t.Helper()
	if os.Getenv(evsHeapProbeChildEnv) != "" {
		return false
	}
	evsHeapProbeRunChild(t, "")
	return true
}

// As evsHeapProbeInChild for a test of several cases, by name: in the parent, runs the calling test once for each case,
// in a child of that case's own, so no case's heap is another's, fails t for each child that fails, and answers true; in
// a child, answers its case's name and false, and the test runs that case alone.
func evsHeapProbeCaseInChild(t *testing.T, names []string) (string, bool) {
	t.Helper()
	if os.Getenv(evsHeapProbeChildEnv) != "" {
		name := os.Getenv(evsHeapProbeCaseEnv)
		if !slices.Contains(names, name) {
			t.Fatalf("a child of %s's for the case %q, which is none of its %q", t.Name(), name, names)
		}
		return name, false
	}
	for _, name := range names {
		evsHeapProbeRunChild(t, name)
	}
	return "", true
}

// Runs the calling test in a stopped-world child, caseName's where it has cases, and fails t with the child's output if
// the child fails or runs no such test.
func evsHeapProbeRunChild(t *testing.T, caseName string) {
	t.Helper()
	if testing.Short() {
		t.Skip("a working-set test streams many times the bound in a child of its own")
	}
	args := []string{"-test.run=^" + t.Name() + "$", "-test.count=1", "-test.v"}
	if timeout := flag.Lookup("test.timeout"); timeout != nil {
		args = append(args, "-test.timeout="+timeout.Value.String())
	}
	godebug := "gcstoptheworld=2"
	if inherited := os.Getenv("GODEBUG"); inherited != "" {
		godebug = inherited + "," + godebug
	}
	command := exec.Command(os.Args[0], args...)
	command.Env = append(os.Environ(), evsHeapProbeChildEnv+"=1", evsHeapProbeCaseEnv+"="+caseName, "GODEBUG="+godebug)
	output, err := command.CombinedOutput()
	switch {
	case err != nil:
		t.Errorf("the stopped-world child %s: %v\n%s", caseName, err, output)
	case !strings.Contains(string(output), "--- PASS: "+t.Name()) && !strings.Contains(string(output), "--- SKIP: "+t.Name()):
		t.Errorf("the stopped-world child %s ran no %s:\n%s", caseName, t.Name(), output)
	default:
		t.Logf("the stopped-world child %s:\n%s", caseName, output)
	}
}

// The most the heap grows past its level before f while f runs, sampled at a stopped-world collection every
// evsHeapProbeSampleWait: what f holds across a sample counts, and garbage never does. A sample is the heap that
// collection itself marked live (runtime/metrics' /gc/heap/live:bytes), never HeapAlloc, which also counts whatever f
// allocated after the collection and before the sampler ran again, a gap a loaded machine stretches; but never past the
// heap's objects (/memory/classes/heap/objects:bytes), since the marked bytes can count one object twice. The runtime's
// greyobject (runtime/mgcmark.go) checks an object's mark and then sets it, unsynchronized, and adds a noscan object's
// size to bytesMarked, so two mark workers that reach one object at once each count it: a WriteAtTip measure whose
// 80 MiB arena of segments is reachable through a dozen slices sampled 86.8 MB of growth in about half its runs, and
// GODEBUG=gctrace=1 showed the cycle, 86->86->166 MB, live past the heap (2026-12-01). After a stopped-world
// collection, which sweeps before runtime.GC returns, the heap's objects are the true live heap and what f allocated
// since, and the marked bytes are the true live heap and any double count: neither is ever below the true live heap,
// so the lesser of the two hides no growth and drops the double count. Only in a working-set test's child
// (evsHeapProbeInChild). Two collections settle the baseline, the second emptying what sync.Pool kept through the
// first. A caller keeps live through f whatever it allocated before f (runtime.KeepAlive): a buffer freed while f runs
// lowers the heap under the baseline and hides that much of f's growth.
func evsHeapGrowthWhile(t *testing.T, f func()) uint64 {
	t.Helper()
	return evsHeapGrowth(t, f, false)
}

// As evsHeapGrowthWhile, and also what f still holds when it returns, through one more stopped-world sample once f has
// returned: an f that ends within one evsHeapProbeSampleWait can run wholly between two samples and show none of what it
// kept. The caller keeps what f returns live past this call (runtime.KeepAlive), or that last sample cannot count it. A
// working-set test's control, which must show that a bulk copy crosses the bound, measures that copy with this.
func evsHeapGrowthHeld(t *testing.T, f func()) uint64 {
	t.Helper()
	return evsHeapGrowth(t, f, true)
}

// The sampling of evsHeapGrowthWhile, with one more sample after f returns where held asks for it.
func evsHeapGrowth(t *testing.T, f func(), held bool) uint64 {
	t.Helper()
	if os.Getenv(evsHeapProbeChildEnv) == "" {
		t.Fatalf("evsHeapGrowthWhile samples exactly only in a stopped-world child: begin %s with evsHeapProbeInChild", t.Name())
	}
	samples := []metrics.Sample{{Name: "/gc/heap/live:bytes"}, {Name: "/memory/classes/heap/objects:bytes"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() != metrics.KindUint64 || samples[1].Value.Kind() != metrics.KindUint64 {
		t.Fatalf("this runtime reports no /gc/heap/live:bytes or /memory/classes/heap/objects:bytes")
	}
	// the most a sample's marked bytes passed the heap's objects, which the clamp took off
	clamped := uint64(0)
	// the heap the last collection marked live, but never past the heap's objects (see above)
	live := func() uint64 {
		metrics.Read(samples)
		marked, objects := samples[0].Value.Uint64(), samples[1].Value.Uint64()
		if objects < marked {
			clamped = max(clamped, marked-objects)
			return objects
		}
		return marked
	}
	runtime.GC()
	runtime.GC()
	baseline := live()
	peak := uint64(0)
	done := make(chan struct{})
	var sampling sync.WaitGroup
	sampling.Add(1)
	go func() {
		defer sampling.Done()
		for {
			runtime.GC()
			marked := live()
			peak = max(peak, marked-min(marked, baseline))
			select {
			case <-done:
				return
			case <-time.After(evsHeapProbeSampleWait):
			}
		}
	}()
	f()
	close(done)
	sampling.Wait()
	if held {
		runtime.GC()
		marked := live()
		peak = max(peak, marked-min(marked, baseline))
	}
	if os.Getenv(evsHeapProbeDebugEnv) != "" {
		t.Logf("the marked bytes passed the heap's objects by %d bytes at most, a double count left out", clamped)
	}
	return peak
}

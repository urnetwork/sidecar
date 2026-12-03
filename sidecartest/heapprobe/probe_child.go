//go:build !js

// The parent's run of a child and the child's measure. A parent re-executes the test binary for the calling test
// alone, naming the case in the child's environment and adding gcstoptheworld=2 to its GODEBUG; the child's Run for
// that case measures fn and logs a line the parent looks for, so a child that passes without measuring the case, as
// one whose Run was renamed or skipped would, fails its parent.

package heapprobe

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"runtime/metrics"
	"strings"
	"sync"
	"testing"
	"time"
)

// Set in a child a parent starts, to the name of the case it measures.
const childCaseEnv = "SIDECAR_HEAPPROBE_CASE"

// Set, to anything, to have each measure log how far its samples were clamped to the heap's objects. The child
// inherits it from the test's environment.
const debugEnv = "SIDECAR_HEAPPROBE_DEBUG"

// What the child's GODEBUG must hold: a collector that stops the world, and sweeps before it returns.
const stopTheWorldGodebug = "gcstoptheworld=2"

// The metrics a sample reads: what the last collection marked live, and the heap's object bytes, which bound it.
const (
	liveMetricName    = "/gc/heap/live:bytes"
	objectsMetricName = "/memory/classes/heap/objects:bytes"
)

// The line a child logs for each case it measured, which its parent looks for.
func measuredMarker(name string) string {
	return fmt.Sprintf("heapprobe: measured case %q", name)
}

// The message a child fails with past its limit.
func overLimitMarker(name string) string {
	return fmt.Sprintf("heapprobe: case %q grew past its limit", name)
}

// The measure running in this process, which Sample folds a forced sample into; at most one.
var activeMeasure = struct {
	stateLock sync.Mutex
	measure   *measure
	// the cases this process measured, so a name measured twice fails
	measuredNames map[string]bool
}{measuredNames: map[string]bool{}}

// In a parent: runs t's test in a child for name's case and answers what it did. In a child: measures fn when this
// is the child's case, failing the child's t past limit, and answers nil.
func run(t *testing.T, name string, fn func(), limit uint64, settings *Settings) *childResult {
	t.Helper()
	childCase, inChild := os.LookupEnv(childCaseEnv)
	if inChild {
		if childCase == name {
			measureInChild(t, name, fn, limit, settings)
		}
		return nil
	}
	return runChild(t, name)
}

// The -test.run pattern that matches t's test alone: each level of its name, quoted and anchored.
func exactTestPattern(testName string) string {
	levels := strings.Split(testName, "/")
	for index, level := range levels {
		levels[index] = "^" + regexp.QuoteMeta(level) + "$"
	}
	return strings.Join(levels, "/")
}

// Runs t's test again in a child for name's case, under the parent's deadline, and reads what it did.
func runChild(t *testing.T, name string) *childResult {
	t.Helper()
	args := []string{"-test.run=" + exactTestPattern(t.Name()), "-test.count=1", "-test.v"}
	if timeout := flag.Lookup("test.timeout"); timeout != nil {
		args = append(args, "-test.timeout="+timeout.Value.String())
	}
	if testing.Short() {
		args = append(args, "-test.short")
	}
	godebug := stopTheWorldGodebug
	if inherited := os.Getenv("GODEBUG"); inherited != "" {
		godebug = inherited + "," + godebug
	}
	// the parent's deadline ends the child too, so a parent that times out leaves no child running
	ctx := context.Background()
	if deadline, ok := t.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	command := exec.CommandContext(ctx, os.Args[0], args...)
	command.Env = append(os.Environ(), childCaseEnv+"="+name, "GODEBUG="+godebug)
	outputBytes, err := command.CombinedOutput()
	output := string(outputBytes)
	switch {
	case err != nil:
		return &childResult{reason: fmt.Sprintf("the stopped-world child failed: %v", err), output: output}
	case !strings.Contains(output, "--- PASS: "+t.Name()):
		return &childResult{reason: fmt.Sprintf("the stopped-world child ran no %s", t.Name()), output: output}
	case !strings.Contains(output, measuredMarker(name)):
		return &childResult{reason: "the stopped-world child measured no case of that name", output: output}
	}
	t.Logf("heapprobe: the stopped-world child of case %q:\n%s", name, output)
	return &childResult{passed: true, output: output}
}

// One child's measure of one case.
type measure struct {
	stateLock sync.Mutex
	samples   []metrics.Sample
	// the live heap before fn began
	baseline uint64
	// the most the live heap passed baseline by
	peak uint64
	// the most a sample's marked bytes passed the heap's objects, which the clamp took off
	clamped     uint64
	sampleCount int
}

// The live heap after a stopped-world collection, never past the heap's objects, folded into the peak. The root's
// evs_heap_probe_test.go gives the reason for the clamp: after a collection that sweeps before runtime.GC returns, the
// heap's objects are the true live heap and what was allocated since, and the marked bytes are the true live heap and
// any double count, so the lesser of the two hides no growth.
func (self *measure) sample() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	runtime.GC()
	live := self.readLiveWithLock()
	self.peak = max(self.peak, live-min(live, self.baseline))
	self.sampleCount += 1
}

func (self *measure) readLiveWithLock() uint64 {
	metrics.Read(self.samples)
	marked, objects := self.samples[0].Value.Uint64(), self.samples[1].Value.Uint64()
	if objects < marked {
		self.clamped = max(self.clamped, marked-objects)
		return objects
	}
	return marked
}

// The measure Sample folds into, if one runs.
func sampleActive() {
	var running *measure
	func() {
		activeMeasure.stateLock.Lock()
		defer activeMeasure.stateLock.Unlock()
		running = activeMeasure.measure
	}()
	if running != nil {
		running.sample()
	}
}

// Measures fn in this child: two collections settle the baseline, the second emptying what sync.Pool kept through the
// first, then a sampler forces a collection every interval while fn runs, and fn may force more with Sample.
func measureInChild(t *testing.T, name string, fn func(), limit uint64, settings *Settings) {
	t.Helper()
	if !strings.Contains(os.Getenv("GODEBUG"), stopTheWorldGodebug) {
		t.Fatalf("heapprobe: case %q runs in a child whose GODEBUG lacks %s, so its samples would count churn", name, stopTheWorldGodebug)
	}
	if settings.SampleInterval <= 0 {
		t.Fatalf("heapprobe: case %q: a sample interval of %v", name, settings.SampleInterval)
	}
	running := &measure{
		samples: []metrics.Sample{{Name: liveMetricName}, {Name: objectsMetricName}},
	}
	metrics.Read(running.samples)
	if running.samples[0].Value.Kind() != metrics.KindUint64 || running.samples[1].Value.Kind() != metrics.KindUint64 {
		t.Fatalf("heapprobe: this runtime reports no %s or %s", liveMetricName, objectsMetricName)
	}
	refusal := func() string {
		activeMeasure.stateLock.Lock()
		defer activeMeasure.stateLock.Unlock()
		switch {
		case activeMeasure.measuredNames[name]:
			return fmt.Sprintf("heapprobe: case %q measured twice in one test: give each case a name of its own", name)
		case activeMeasure.measure != nil:
			return fmt.Sprintf("heapprobe: case %q began inside another measure", name)
		}
		activeMeasure.measuredNames[name] = true
		return ""
	}()
	if refusal != "" {
		t.Fatal(refusal)
	}
	func() {
		running.stateLock.Lock()
		defer running.stateLock.Unlock()
		runtime.GC()
		runtime.GC()
		running.baseline = running.readLiveWithLock()
	}()
	func() {
		activeMeasure.stateLock.Lock()
		defer activeMeasure.stateLock.Unlock()
		activeMeasure.measure = running
	}()
	defer func() {
		activeMeasure.stateLock.Lock()
		defer activeMeasure.stateLock.Unlock()
		activeMeasure.measure = nil
	}()

	done := make(chan struct{})
	var sampling sync.WaitGroup
	sampling.Add(1)
	go func() {
		defer sampling.Done()
		for {
			running.sample()
			select {
			case <-done:
				return
			case <-time.After(settings.SampleInterval):
			}
		}
	}()
	// fn may end the test with Fatal, which exits this goroutine through the defer
	func() {
		defer func() {
			close(done)
			sampling.Wait()
		}()
		fn()
	}()
	// what fn left held at its end counts too
	running.sample()

	var peak, baseline, clamped uint64
	var sampleCount int
	func() {
		running.stateLock.Lock()
		defer running.stateLock.Unlock()
		peak, baseline, clamped, sampleCount = running.peak, running.baseline, running.clamped, running.sampleCount
	}()
	t.Logf("%s: grew %d bytes at most past %d, over %d samples, against a limit of %d", measuredMarker(name), peak, baseline, sampleCount, limit)
	if os.Getenv(debugEnv) != "" {
		t.Logf("heapprobe: case %q: the marked bytes passed the heap's objects by %d bytes at most, a double count left out", name, clamped)
	}
	if limit < peak {
		t.Errorf("%s: %d bytes past its level before it ran, over the limit of %d", overLimitMarker(name), peak, limit)
	}
}

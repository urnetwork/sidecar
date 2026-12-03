// A child-process working-set probe that any package's tests can use (§22.5's heap probe; owner decisions 814 to
// 816). A working-set test streams many times its bound through one path and holds the heap's growth under that
// bound, §11.15's 4 MiB unless its path names another, and Run fails it past the bound.
//
// Run measures in a child process. The test binary runs the calling test again, alone, with a collector that stops
// the world (GODEBUG gcstoptheworld=2). While fn runs, the child forces a collection every Settings.SampleInterval and
// samples the heap that collection marked live (runtime/metrics' /gc/heap/live:bytes), never HeapAlloc, against the
// level settled before fn began. A concurrent collector counts what a call allocates while it marks as held, so on a
// loaded machine the call's churn, not what it holds, decides the sample: the root's evs working-set tests measured 2
// to 3 MiB held and 10 to 30 MiB sampled before they moved to a stopped world. With the world stopped, only what fn
// holds across a collection counts. A sample is never more than the heap's object bytes
// (/memory/classes/heap/objects:bytes), since two mark workers can each count one large object; the root package's
// evs_heap_probe_test.go, whose method this package follows for every package's tests, says how that was found.
//
// The package imports no package of this module, so every package's tests can use it, the root's external tests
// among them; an internal test of the root cannot, since the root never imports its own child. On js, which has no
// processes, Run skips (§22.5: js runs no working-set test).
//
// A working-set test never runs beside another in one process: Run reads the whole process's heap, so a test that
// calls it never calls t.Parallel, and the child runs that test alone.

package heapprobe

import (
	"testing"
	"time"
)

// How the probe samples.
type Settings struct {
	// How long fn runs between two forced samples. Each sample stops the world for a collection, so a buffer fn holds
	// across a sample counts, and one it holds for less than this may not; a path that holds the most at a point it
	// knows calls Sample there. 1 ms, the root's evs probe's. Positive.
	SampleInterval time.Duration
}

// A new instance on every call.
func DefaultSettings() *Settings {
	return &Settings{
		SampleInterval: time.Millisecond,
	}
}

// Measures fn in a child process and fails t if the heap's live bytes grew past limit while fn ran.
//
// In the parent, Run runs t's test again in a child for name's case alone, and fails t with the child's output if the
// child fails or never measures that case. In the child, Run measures fn and fails the child's t past limit, and every
// other Run of the test leaves its fn unrun. So a test may measure several cases, each in a child of its own, each
// under a name of its own. What the test does around Run runs in the parent and in each child, and nothing it does
// before Run is measured: keep live through fn what fn reads that the test made beforehand (runtime.KeepAlive), since
// a buffer freed while fn runs lowers the heap under the level fn started from and hides that much of fn's growth.
func Run(t *testing.T, name string, fn func(), limit uint64) {
	t.Helper()
	RunWithSettings(t, name, fn, limit, DefaultSettings())
}

// As Run, sampling as settings say.
func RunWithSettings(t *testing.T, name string, fn func(), limit uint64, settings *Settings) {
	t.Helper()
	result := run(t, name, fn, limit, settings)
	if result != nil && !result.passed {
		t.Errorf("heapprobe: case %q: %s\n%s", name, result.reason, result.output)
	}
}

// Forces a sample now, inside a measure: a stopped-world collection, its live heap folded into the measure's peak.
// A test's fn calls it where it holds the most, so the measure need not catch that moment by its interval. Outside a
// measure, in a parent and in every test that measures nothing, it does nothing.
func Sample() {
	sampleActive()
}

// What a child did, as its parent read it.
type childResult struct {
	passed bool
	// why the case did not pass
	reason string
	// the child's combined output
	output string
}

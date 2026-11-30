package dnsservice_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/dnsservice"
)

// The root's directory under a loop's snapshot directory.
func feedTestRootDirectory(feed *testFeed) string {
	return filepath.Join(feed.dir, strings.TrimSuffix(edgeTestRoot, "."))
}

// Close lets the root's directory go, so the block that restarts on it holds it at once.
func TestFeedLoopLetsItsDirectoryGoAtClose(t *testing.T) {
	feed := newTestFeed(t)
	loop := feed.start(t, feed.deps(feed.feed, feed.edge), feed.edge)
	awaitServed(t, feed.edge, 1)
	loop.Close()
	successor, err := dnsservice.NewSnapshotFile(feedTestRootDirectory(feed), edgeTestRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer successor.Close()
	if !successor.Held() {
		t.Fatal("a closed loop still holds its directory")
	}
}

// A loop whose context ends with no Close, as a block's process dies, lets its directory go once its loops
// have ended; a Close after a successor took it writes nothing over the successor's.
func TestFeedLoopLetsItsDirectoryGoWhenItsContextEnds(t *testing.T) {
	feed := newTestFeed(t)
	ctx, cancel := context.WithCancel(t.Context())
	loop, err := dnsservice.NewFeedLoop(ctx, feed.edge.host.ServiceHost(), feed.edge.settings, feed.deps(feed.feed, feed.edge))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(loop.Close)
	awaitServed(t, feed.edge, 1)
	cancel()
	select {
	case <-loop.ReleasedForTest():
	case <-t.Context().Done():
		t.Fatal("the ended loop never let its directory go")
	}
	successor, err := dnsservice.NewSnapshotFile(feedTestRootDirectory(feed), edgeTestRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer successor.Close()
	if !successor.Held() {
		t.Fatal("an ended loop still holds its directory")
	}
	// the served view was never written, its interval never passing on the test's clock, so Close tries it
	loop.Close()
	if held := feed.edge.host.Metrics.Value("urnetwork_dnsedge_snapshot_writes_total", "held"); held != 1 {
		t.Errorf("Close's write over the successor's directory: held %v", held)
	}
	if _, err := successor.Load(feed.edge.settings); err == nil {
		t.Error("Close wrote into the successor's directory")
	}
}

// A block started beside a running one on the same directory, as a redeploy overlaps them, serves the
// running block's snapshot read-only, leaving its write in progress alone; its writes are refused and
// counted until the running block closes, and then its next write takes the directory over.
func TestFeedLoopSecondBlockServesReadOnlyAndTakesOverItsDirectory(t *testing.T) {
	feed := newTestFeed(t)
	first := feed.start(t, feed.deps(feed.feed, feed.edge), feed.edge)
	last := feed.write(t, []dnsservice.DnsRecordSet{feedTestTxt("a", "kept")}, nil)
	awaitServed(t, feed.edge, last)
	advanceUntil(t, feed.edge.clock, first, "the first block's write", func() bool {
		written, _ := first.WrittenSerialForTest(edgeTestRoot)
		return written == last
	})
	inProgress := filepath.Join(feedTestRootDirectory(feed), "replaced-1-2.ndjson.tmp")
	if err := os.WriteFile(inProgress, []byte(`{"format":1`), 0o600); err != nil {
		t.Fatal(err)
	}

	second := newTestEdge(t, feed.edge.settings)
	down := newScriptedFeed()
	down.failAll()
	secondLoop := feed.start(t, feed.deps(down, second), second)
	awaitServed(t, second, last)
	if _, err := os.Stat(inProgress); err != nil {
		t.Fatalf("the second block's start removed the first's write in progress: %v", err)
	}
	advanceUntil(t, second.clock, secondLoop, "the second block's refused write", func() bool {
		return 1 <= second.host.Metrics.Value("urnetwork_dnsedge_snapshot_writes_total", "held")
	})
	if written, _ := secondLoop.WrittenSerialForTest(edgeTestRoot); written != 0 {
		t.Fatalf("the second block wrote %d into a held directory", written)
	}

	first.Close()
	advanceUntil(t, second.clock, secondLoop, "the second block's takeover", func() bool {
		written, _ := secondLoop.WrittenSerialForTest(edgeTestRoot)
		return written == last
	})
	if _, err := os.Stat(inProgress); !os.IsNotExist(err) {
		t.Errorf("the takeover left the first block's half-written file: %v", err)
	}
	other, err := dnsservice.NewSnapshotFile(feedTestRootDirectory(feed), edgeTestRoot)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if other.Held() {
		t.Error("the second block does not hold the directory it took over")
	}
}

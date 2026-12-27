//go:build sidecar_check

// Blocking operations in the native harness must be visible to its wait meter. The analyzer and its exceptions, which are
// lifecycle barriers and transport operations and not run policy, are sidecartest/harnesswaits'.
package check

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/sidecartest/harnesswaits"
)

// The analyzer scans every leg of the harness, including host-only tools.
func TestHarnessWaitsAreRegistered(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	var findings []string
	for _, file := range repository.sourceFiles(t) {
		path := filepath.Base(file.path)
		if file.packageName != "." || !harnesswaits.IsHarnessFile(path) {
			continue
		}
		findings = append(findings, harnesswaits.BlockingFindings(path, file.fileSet, file.syntax)...)
	}
	slices.Sort(findings)
	failFindings(t, "harness waits", findings)
}

// A seeded tool includes a receive in the body of a poll, a sleep, a condition wait and two channel ranges.
func TestHarnessWaitsCatchPlantedReceive(t *testing.T) {
	const path = "harness_tool_seed.go"
	source := `package sidecar
	func tool(ch chan struct{}) {
		select {case <-ch: <-ch; default:}
		time.Sleep(delay)
		cond.Wait()
		for range ch {}
		messages := make(chan int)
		for message := range messages { use(message) }
		for range []string{} {}
	}`
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, path, source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	findings := harnesswaits.BlockingFindings(path, files, file)
	expected := []string{"3: <-ch", "4: time.Sleep(delay)", "5: cond.Wait()", "6: range ch", "8: range messages"}
	if len(findings) != len(expected) {
		t.Fatalf("expected %d blocking operations: %v", len(expected), findings)
	}
	for i, operation := range expected {
		if !strings.Contains(findings[i], path+":"+operation) {
			t.Errorf("finding: %s", findings[i])
		}
	}
}

// A lifecycle allowance cannot authorize a task wait, another receive,
// or the same expression moved to a different path.
func TestHarnessWaitsKeepSessionLifecycleSeparate(t *testing.T) {
	const path = "harness_session_lease.go"
	const source = `package sidecar
	func (self *worker) maintain() {
		select { case <-self.ctx.Done(): case <-task: }
	}
	func (self *worker) taskWait() { <-self.ctx.Done() }`
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, path, source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []string{path, "harness_attached_tools.go"} {
		findings := harnesswaits.BlockingFindings(candidate, files, file)
		want := 3
		if candidate == path {
			want = 2
		}
		body := strings.Join(findings, "\n")
		if len(findings) != want || !strings.Contains(body, "<-task in maintain") || !strings.Contains(body, "<-self.ctx.Done() in taskWait") {
			t.Fatalf("%s findings %v", candidate, findings)
		}
	}
}

// Only the detached service's teardown may join the recovery worker.
func TestHarnessWaitsKeepEnclaveTeardownSeparate(t *testing.T) {
	const path = "harness_serve.go"
	const source = `package sidecar
	func (self *worker) start() func() {
		return func() { service.reopening.Wait(); task.Wait() }
	}
	func (self *worker) turn() { service.reopening.Wait() }`
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, path, source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	findings := harnesswaits.BlockingFindings(path, files, file)
	body := strings.Join(findings, "\n")
	if len(findings) != 2 || !strings.Contains(body, "task.Wait() in start") ||
		!strings.Contains(body, "service.reopening.Wait() in turn") {
		t.Fatalf("unexpected lifecycle findings %v", findings)
	}
}

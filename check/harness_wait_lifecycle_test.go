//go:build sidecar_check

// Check transport waits and teardown order against the registered lifecycle.
package check

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"
)

// Bind each operation to its receiver, method and enclosing select or
// cleanup pair. A repeated operation never inherits the first allowance.
func harnessLifecycleWaits(path string, fileSet *token.FileSet, fn *ast.FuncDecl) map[ast.Node]bool {
	if fn.Recv == nil || len(fn.Recv.List) != 1 {
		return nil
	}
	text := func(n ast.Node) string { return astExpressionText(fileSet, n) }
	method := path + ":" + text(fn.Recv.List[0].Type) + ":" + fn.Name.Name
	allowed := map[ast.Node]bool{}
	used := map[string]bool{}
	authorize := func(shape string, operations ...ast.Node) {
		if !used[shape] {
			used[shape] = true
			for _, operation := range operations {
				allowed[operation] = true
			}
		}
	}
	ast.Inspect(fn.Body, func(node ast.Node) bool {
		switch stmt := node.(type) {
		case *ast.BlockStmt:
			// Both joins follow cancellation. The model calls they
			// drain use K-91 or K-6 while work is active.
			for i, line := range stmt.List {
				expression, ok := line.(*ast.ExprStmt)
				if !ok || i == 0 {
					continue
				}
				switch method {
				case "harness_step_review.go:*harnessStepReviews:close":
					if text(stmt.List[i-1]) == "self.cancel()" && text(line) == "self.active.Wait()" {
						authorize("reviewers", expression.X)
					}
				case "harness_cache_pause.go:*Harness:renewWhileWaiting":
					if text(stmt.List[i-1]) == "cancel()" && text(line) == "work.Wait()" {
						authorize("renewal", expression.X)
					}
				}
			}
		case *ast.GoStmt:
			// These observers exist only to tear down an authenticated view.
			body, ok := stmt.Call.Fun.(*ast.FuncLit)
			if !ok || len(body.Body.List) < 2 {
				return true
			}
			first, ok := body.Body.List[0].(*ast.ExprStmt)
			if !ok {
				return true
			}
			switch method {
			case "harness_remote_daemon.go:*harnessDaemonRemote:control":
				if text(first) == "<-key.done" && text(body.Body.List[1]) == "cancel()" {
					authorize("control", first.X)
				}
			case "harness_remote_management.go:*harnessManagementHost:connectWithLock":
				if text(first) == "<-link.closed" && text(body.Body.List[1]) == "self.lost(link)" {
					authorize("disconnect", first.X)
				}
			}
		case *ast.SelectStmt:
			var arms []string
			var operations []ast.Node
			for _, entry := range stmt.Body.List {
				arm := entry.(*ast.CommClause)
				if arm.Comm == nil {
					return true
				}
				arms = append(arms, text(arm.Comm))
				switch comm := arm.Comm.(type) {
				case *ast.ExprStmt:
					operations = append(operations, comm.X)
				case *ast.AssignStmt:
					operations = append(operations, comm.Rhs[0])
				}
			}
			shape := strings.Join(arms, " | ")
			switch method + ":" + shape {
			case "harness_remote_child.go:*HarnessRemoteChild:follow:<-ctx.Done() | <-h.clock.After(h.settings.WorkEventInterval)":
				// Pace authenticated status observations. A waiting parent uses K-32.
			case "harness_remote_event_stream.go:*HarnessRemoteSession:receiveEvents:<-self.closed | event := <-events",
				"harness_remote_event_stream.go:*HarnessRemoteSession:receiveEvents:<-self.closed | stream.replies <- response",
				"harness_remote_event_stream.go:*HarnessRemoteSession:receiveReply:<-ctx.Done() | <-self.closed | response := <-self.stream.replies":
				// One transport reader separates replies from the bounded UI queue.
			case "harness_remote_roster.go:*Sidecar:WatchRemoteHarnesses:<-stop | <-client.ctx.Done() | <-next",
				"harness_remote_watch_receive.go:*harnessWatchSender:tail:<-ctx.Done() | <-changed":
				// Notify the roster observer or publish journal changes.
			case "harness_step_review.go:*harnessStepReviews:consult:self.findings <- advice | <-self.ctx.Done()":
				// Each K-91 consult already has a reserved delivery slot.
			case "harness_remote_session.go:*HarnessRemoteSession:callStream:<-ctx.Done() | <-self.closed | self.busy <- struct{}{}":
				// Return exactly the serialization token acquired by the link writer.
				body := stmt.Body.List[2].(*ast.CommClause).Body
				if len(body) != 1 {
					return true
				}
				release, ok := body[0].(*ast.DeferStmt)
				if !ok {
					return true
				}
				fn, ok := release.Call.Fun.(*ast.FuncLit)
				if !ok || len(fn.Body.List) != 1 || text(fn.Body.List[0]) != "<-self.busy" {
					return true
				}
				operations = append(operations, fn.Body.List[0].(*ast.ExprStmt).X)
			default:
				return true
			}
			authorize(shape, operations...)
		}
		return true
	})
	return allowed
}

// Extra receives, changes to the channel and joins before cancellation
// must fail, even in a previously accepted arm.
func TestHarnessWaitsRejectExtraTransportAndTeardown(t *testing.T) {
	const tail = "select { case <-ctx.Done(): return; case <-changed: }"
	const role = "func (self *harnessWatchSender) tail()"
	const closeReview = "func (self *harnessStepReviews) close()"
	const control = "func (self *harnessDaemonRemote) control()"
	const write = "select {case <-ctx.Done(): case <-self.closed: case self.busy <- struct{}{}: defer func(){ <-self.busy }()}"
	const stream = "func (self *HarnessRemoteSession) callStream()"
	for _, trial := range []struct {
		file, method, body string
		want               int
	}{
		{file: "harness_remote_watch_receive.go", method: role, body: tail},
		{file: "harness_remote_watch_receive.go", method: role, body: tail + "; " + tail, want: 2},
		{file: "harness_remote_watch_receive.go", method: role, body: tail + "; <-changed", want: 1},
		{file: "harness_remote_watch_receive.go", method: role, body: strings.Replace(tail, "changed:", "changed: <-changed", 1), want: 1},
		{file: "harness_remote_watch_receive.go", method: role, body: strings.Replace(tail, "changed", "other", 1), want: 2},
		{file: "harness_remote_watch_receive.go", method: strings.Replace(role, "harnessWatchSender", "other", 1), body: tail, want: 2},
		{file: "harness_remote_session.go", method: stream, body: write},
		{file: "harness_remote_session.go", method: stream, body: write + "; <-self.busy", want: 1},
		{file: "harness_remote_session.go", method: stream, body: strings.Replace(write, "<-self.busy", "<-other", 1), want: 3},
		{file: "harness_remote_daemon.go", method: control, body: "go func(){ <-key.done; cancel() }()"},
		{file: "harness_remote_daemon.go", method: control, body: "<-key.done; cancel()", want: 1},
		{file: "harness_remote_daemon.go", method: control, body: "go func(){ <-key.done; <-key.done; cancel() }()", want: 2},
		{file: "harness_step_review.go", method: closeReview, body: "self.cancel(); self.active.Wait()"},
		{file: "harness_step_review.go", method: closeReview, body: "self.active.Wait(); self.cancel()", want: 1},
		{file: "harness_step_review.go", method: closeReview, body: "self.cancel(); self.active.Wait(); self.active.Wait()", want: 1},
		{file: "harness_cache_pause.go", method: "func (self *Harness) renewWhileWaiting()", body: "work.Wait()", want: 1},
		{file: "harness_attempts.go", method: "func (self *harnessAgent) parallelAttempts()", body: "select {case <-ctx.Done(): case <-item.idle:}", want: 2},
	} {
		fset := token.NewFileSet()
		source := "package sidecar\n" + trial.method + "{" + trial.body + "}"
		file, err := parser.ParseFile(fset, trial.file, source, 0)
		if err != nil {
			t.Fatal(err)
		}
		if got := harnessWaitFindings(trial.file, fset, file); len(got) != trial.want {
			t.Fatalf("%s found %v, want %d", source, got, trial.want)
		}
	}
}

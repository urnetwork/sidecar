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
		case *ast.IfStmt:
			// Both shutdown paths pair the join with its ownership guard.
			// Only the outer method can own this pair.
			body := fn.Body.List
			if len(body) < 2 || body[1] != stmt || stmt.Init != nil || stmt.Else != nil {
				return true
			}
			steps := stmt.Body.List
			switch method {
			case "harness.go:*Harness:Close":
				// A second closer must release the state lock before joining the first.
				if text(body[0]) != "self.stateLock.Lock()" || text(stmt.Cond) != "self.closeDone != nil" ||
					len(steps) != 4 || text(steps[0]) != "done := self.closeDone" ||
					text(steps[1]) != "self.stateLock.Unlock()" || text(steps[2]) != "<-done" || text(steps[3]) != "return" {
					return true
				}
				// The first closer publishes that same channel, then defers closing
				// it as soon as it releases the lock after copying the agents.
				if len(body) < 9 || text(body[2]) != "done := make(chan struct{})" ||
					text(body[3]) != "self.closeDone = done" || text(body[4]) != "self.closed = true" ||
					text(body[5]) != "agents := []*harnessAgent{}" || text(body[7]) != "self.stateLock.Unlock()" ||
					text(body[8]) != "defer close(done)" {
					return true
				}
				snapshot, ok := body[6].(*ast.RangeStmt)
				if ok && snapshot.Tok == token.DEFINE && snapshot.Key != nil && snapshot.Value != nil &&
					text(snapshot.Key) == "_" && text(snapshot.Value) == "agent" && text(snapshot.X) == "self.agents" &&
					len(snapshot.Body.List) == 1 && text(snapshot.Body.List[0]) == "agents = append(agents, agent)" {
					authorize("close owner", steps[2].(*ast.ExprStmt).X)
				}
			case "harness_component.go:*sidecarHarness:close":
				// The component must finish teardown before retiring its delivery lookup.
				if text(body[0]) == "<-self.stopHarness()" && text(stmt.Cond) == "self.removeDeliveryLookup != nil" &&
					len(steps) == 1 && text(steps[0]) == "self.removeDeliveryLookup()" {
					authorize("component", body[0].(*ast.ExprStmt).X)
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
			case "harness_component.go:*Sidecar:drainHarnessClaims:<-drained | <-wait.Done() | <-self.ctx.Done()":
				// Seal session admission and stop the Harness before joining releases.
				// The caller, the lease timeout and direct Close can each interrupt the join.
				steps := fn.Body.List
				params := fn.Type.Params.List
				if len(params) != 1 || len(params[0].Names) != 1 || params[0].Names[0].Name != "ctx" ||
					text(params[0].Type) != "context.Context" || len(steps) != 11 || steps[10] != stmt {
					return true
				}
				returnsOn := func(step ast.Stmt, condition string) bool {
					guard, ok := step.(*ast.IfStmt)
					return ok && guard.Init == nil && guard.Else == nil && text(guard.Cond) == condition &&
						len(guard.Body.List) == 1 && text(guard.Body.List[0]) == "return"
				}
				if text(steps[0]) != "component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName)" ||
					!returnsOn(steps[1], "err != nil") || text(steps[2]) != "claims := component.harness.sessionClaims" ||
					text(steps[3]) != "drained := claims.seal()" || !returnsOn(steps[4], "drained == nil") {
					return true
				}
				if text(steps[5]) != "wait, cancel := context.WithCancel(ctx)" || text(steps[6]) != "defer cancel()" ||
					text(steps[7]) != "stop := claims.clock.AfterFunc(claims.settings.SessionClaimTimeout, cancel)" ||
					text(steps[8]) != "defer stop()" || text(steps[9]) != "component.stopHarness()" {
					return true
				}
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
	const closeOwner = "func (self *Harness) Close()"
	const joinOwner = "self.stateLock.Lock(); if self.closeDone != nil { done := self.closeDone; self.stateLock.Unlock(); <-done; return }; " +
		"done := make(chan struct{}); self.closeDone = done; self.closed = true; " +
		"agents := []*harnessAgent{}; for _, agent := range self.agents { agents = append(agents, agent) }; " +
		"self.stateLock.Unlock(); defer close(done)"
	const closeComponent = "func (self *sidecarHarness) close()"
	const retire = "if self.removeDeliveryLookup != nil { self.removeDeliveryLookup() }"
	const joinComponent = "<-self.stopHarness(); " + retire
	const drain = "func (self *Sidecar) drainHarnessClaims(ctx context.Context)"
	const seal = "component, err := sidecarComputeComponent[sidecarHarness](self, harnessComponentName); if err != nil { return }; " +
		"claims := component.harness.sessionClaims; drained := claims.seal(); if drained == nil { return }; "
	const budget = "wait, cancel := context.WithCancel(ctx); defer cancel(); " +
		"stop := claims.clock.AfterFunc(claims.settings.SessionClaimTimeout, cancel); defer stop(); "
	const release = "select { case <-drained: case <-wait.Done(): case <-self.ctx.Done(): }"
	const joinClaims = seal + budget + "component.stopHarness(); " + release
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
		{file: "harness.go", method: closeOwner, body: joinOwner},
		{file: "harness.go", method: closeOwner, body: strings.Replace(joinOwner, "self.stateLock.Unlock(); <-done", "<-done; self.stateLock.Unlock()", 1), want: 1},
		{file: "harness.go", method: closeOwner, body: strings.Replace(joinOwner, "done := self.closeDone", "done := task", 1), want: 1},
		{file: "harness.go", method: closeOwner, body: strings.Replace(joinOwner, "self.closeDone = done", "self.closeDone = other", 1), want: 1},
		{file: "harness.go", method: closeOwner, body: strings.Replace(joinOwner, "agents :=", "done = make(chan struct{}); agents :=", 1), want: 1},
		{file: "harness.go", method: closeOwner, body: strings.Replace(joinOwner, "defer close(done)", "close(done)", 1), want: 1},
		{file: "harness.go", method: closeOwner, body: joinOwner + "; <-done", want: 1},
		{file: "harness_component.go", method: closeComponent, body: joinComponent},
		{file: "harness_component.go", method: closeComponent, body: retire + "; <-self.stopHarness()", want: 1},
		{file: "harness_component.go", method: closeComponent, body: joinComponent + "; <-self.stopHarness()", want: 1},
		{file: "harness_component.go", method: drain, body: joinClaims},
		{file: "harness_component.go", method: strings.Replace(drain, "*Sidecar", "*task", 1), body: joinClaims, want: 3},
		{file: "harness_component.go", method: drain, body: "ctx = context.Background(); " + joinClaims, want: 3},
		{file: "harness_component.go", method: drain, body: joinClaims + "; " + release, want: 6},
		{file: "harness_component.go", method: drain, body: strings.Replace(joinClaims, "claims.seal()", "task", 1), want: 3},
		{file: "harness_component.go", method: drain, body: strings.Replace(joinClaims, "WithCancel(ctx)", "WithCancel(other)", 1), want: 3},
		{file: "harness_component.go", method: drain, body: strings.Replace(joinClaims, "SessionClaimTimeout", "other", 1), want: 3},
		{file: "harness_component.go", method: drain, body: seal + budget + release + "; component.stopHarness()", want: 3},
		{file: "harness_component.go", method: drain, body: strings.Replace(joinClaims, "case <-self.ctx.Done():", "", 1), want: 2},
		{file: "harness_component.go", method: drain, body: strings.Replace(joinClaims, "<-drained:", "<-drained: <-task;", 1), want: 1},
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

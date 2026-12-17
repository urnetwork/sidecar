//go:build sidecar_check

// Blocking operations in the native harness must be visible to its wait meter.
// The exceptions below are lifecycle barriers and transport operations, not run policy.
package check

import (
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Exceptions bind one operation to a specific file and function. A second receive
// added to the function still needs its own reason.
var harnessWaitExceptions = map[string]string{
	"harness_turn.go:call:stream.waitingCalls.Wait()":                          "Join K-20 event publications after receiving the response.",
	"harness_agent.go:Close:self.parkedWorkers.Wait()":                         "Join approved actions before deleting the workspace.",
	"harness_wait.go:renderHarnessWait:event.Wait()":                           "Decode the event record without waiting.",
	"harness.go:run:<-self.queue":                                              "The event dispatcher sleeps between publications.",
	"harness.go:run:<-self.done":                                               "Unsubscribe ends the dispatcher.",
	"harness.go:run:<-self.graceful":                                           "Drain publications at shutdown.",
	"harness_agent.go:WaitForIdle:<-idle":                                      "The public observer waits for a prompt. Native agent_wait has its own row.",
	"harness_agent.go:WaitForIdle:<-ctx.Done()":                                "Caller cancellation of the public observer.",
	"harness_agent.go:Close:<-idle":                                            "Teardown joins the agent before deleting its workspace.",
	"harness_agent.go:waitWorkClosed:<-done":                                   "Teardown joins the final work publication.",
	"harness_daemon.go:harnessDaemonMethods:<-read.changed":                    "An external listener long-polls its event cursor.",
	"harness_daemon.go:harnessDaemonMethods:<-timeout":                         "Long-poll expiry returns the current cursor.",
	"harness_daemon.go:harnessDaemonMethods:<-call.SessionDone":                "The client closed its subscription.",
	"harness_daemon.go:harnessDaemonMethods:<-ctx.Done()":                      "The listener canceled its long poll.",
	"harness_enclave_timeout.go:own:process.Wait()":                            "The process reaper owns operating-system cleanup, even after cancellation.",
	"harness_enclave_timeout.go:own:<-exited":                                  "Reap the exited command and both streams.",
	"harness_enclave_timeout.go:own:<-self.stop":                               "The process owner must kill the command before reaping.",
	"harness_enclave_timeout.go:wait:<-self.completed":                         "K-22's process watchdog compares the stamped exit to the hard limit.",
	"harness_enclave_timeout.go:wait:<-deadline":                               "The process watchdog must interrupt the process at the hard limit.",
	"harness_enclave_timeout.go:wait:<-ctx.Done()":                             "Stop a running command on cancellation.",
	"harness_enclave_timeout.go:wait:<-cleanup":                                "Cleanup after killing a process has its own bounded drain.",
	"harness_instructions.go:harnessInstructionsContext:<-instanceChanged":     "Revocation cancels a read.",
	"harness_instructions.go:harnessInstructionsContext:<-followerChanged":     "Revocation cancels a read.",
	"harness_instructions.go:harnessInstructionsContext:<-lifetime.Done()":     "The replica closed.",
	"harness_instructions.go:harnessInstructionsContext:<-self.ctx.Done()":     "The device closed.",
	"harness_instructions.go:harnessInstructionsContext:<-operationCtx.Done()": "A finished read releases its watcher.",
	"harness_launch.go:releaseWorkSlot:<-self.harness.workSlots":               "The caller owns a slot, so this receive never blocks.",
	"harness_rpc.go:read:<-changed":                                            "Backpressure in the in-process attach pipe.",
	"harness_rpc.go:write:<-changed":                                           "Backpressure in the in-process attach pipe.",
	"harness_rpc_server.go:ServeManage:<-closed":                               "Close the management transport before returning.",
	"harness_view_log.go:attachSession:<-session":                              "The background watcher detaches views on session close.",
	"harness_work.go:wait:<-active":                                            "Teardown joins the final publication.",
	"harness_tool_early.go:keepAside:self.finished.Wait()":                     "Join the read worker before preserving its output.",
	"harness_tools_run.go:runTools:group.Wait()":                               "Join all dispatched workers before recording results.",
	"harness_tools_run.go:runTools:read.finished.Wait()":                       "Join reads started during streaming.",
	"harness_tools_run.go:runTools:early[i].finished.Wait()":                   "Join early reads before recording ordered turn edits.",
	"harness_wait.go:harnessAwaitUnseen:<-ready":                               "Detached watcher of an already delivered steer.",
	"harness_wait.go:harnessAwaitUnseen:<-ctx.Done()":                          "End a detached watcher when its owner closes.",
}

// A nonblocking select's communication clauses poll readiness. Receives inside
// their bodies and nested operands are still checked.
func harnessWaitFindings(path string, fileSet *token.FileSet, file *ast.File) []string {
	var findings []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || path == "harness_wait.go" && fn.Name.Name == "Wait" {
			continue
		}
		polls := map[ast.Node]bool{}
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			switch typed := node.(type) {
			case *ast.SelectStmt:
				if slices.ContainsFunc(typed.Body.List, func(stmt ast.Stmt) bool { return stmt.(*ast.CommClause).Comm == nil }) {
					for _, stmt := range typed.Body.List {
						switch operation := stmt.(*ast.CommClause).Comm.(type) {
						case *ast.ExprStmt:
							polls[operation.X] = true
						case *ast.AssignStmt:
							polls[operation.Rhs[0]] = true
						}
					}
				}
			case *ast.UnaryExpr:
				if typed.Op != token.ARROW || polls[node] {
					return true
				}
			case *ast.CallExpr:
				name := supportLogExpressionName(typed.Fun)
				if name != "Sleep" && name != "Wait" {
					return true
				}
				if name == "Wait" && len(typed.Args) == 4 {
					return true
				}
			default:
				return true
			}
			if _, selectStatement := node.(*ast.SelectStmt); selectStatement {
				return true
			}
			expression := astExpressionText(fileSet, node)
			key := path + ":" + fn.Name.Name + ":" + expression
			if harnessWaitExceptions[key] == "" {
				findings = append(findings, fmt.Sprintf("%s:%d: %s in %s must use Harness.Wait", path, fileSet.Position(node.Pos()).Line, expression, fn.Name.Name))
			}
			return true
		})
	}
	return findings
}

// Print a canonical expression so lines moving in a file cannot invalidate the reason.
func astExpressionText(fileSet *token.FileSet, node ast.Node) string {
	var b strings.Builder
	if err := format.Node(&b, fileSet, node); err != nil {
		return ""
	}
	return b.String()
}

// The analyzer scans every leg of the harness, including host-only tools.
func TestHarnessWaitsAreRegistered(t *testing.T) {
	repository, err := thisCheckout()
	if err != nil {
		t.Fatal(err)
	}
	var findings []string
	for _, file := range repository.sourceFiles(t) {
		path := filepath.Base(file.path)
		if file.isTest || file.packageName != "." || !strings.HasPrefix(path, "harness") {
			continue
		}
		findings = append(findings, harnessWaitFindings(path, file.fileSet, file.syntax)...)
	}
	slices.Sort(findings)
	failFindings(t, "harness waits", findings)
}

// A seeded tool includes a receive in the body of a poll, a sleep and a condition wait.
func TestHarnessWaitsCatchPlantedReceive(t *testing.T) {
	const path = "harness_tool_seed.go"
	source := `package sidecar
	func tool(ch chan struct{}) {
		select {case <-ch: <-ch; default:}
		time.Sleep(delay)
		cond.Wait()
	}`
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, path, source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	findings := harnessWaitFindings(path, files, file)
	if len(findings) != 3 {
		t.Fatalf("expected three blocking operations: %v", findings)
	}
	for i, operation := range []string{"<-ch", "time.Sleep(delay)", "cond.Wait()"} {
		if !strings.Contains(findings[i], fmt.Sprintf("%s:%d: %s", path, i+3, operation)) {
			t.Errorf("finding: %s", findings[i])
		}
	}
}

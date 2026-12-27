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
	"harness_attached_daemon.go:DaemonRunsMethods:<-call.SessionDone":              "Revoke the app control when its daemon session disconnects.",
	"harness_attached_daemon.go:DaemonRunsMethods:<-ctx.Done()":                    "A completed control call releases its disconnect watcher.",
	"harness_remote_management.go:Close:<-self.gone":                               "The last view of another device ended its link and any dial, and leaves once the host let it go.",
	"harness_remote_turn.go:turn:<-turn.ready":                                     "Give the next call to another device its turn on their one link.",
	"harness_remote_turn.go:turn:<-ctx.Done()":                                     "The caller gave up before its turn on the link.",
	"harness_remote_turn.go:turn:<-late":                                           "A turn that doesn't come within the time of a new link is given up. A Stop has no such limit.",
	"harness_session_lease.go:maintain:<-self.ctx.Done()":                          "Stop the lease service on cancellation even while the session is idle.",
	"harness_session_lease.go:maintain:<-self.vault.swapped":                       "An enrollment change terminates the former lease writer.",
	"harness_session_lease.go:maintain:<-ClockAfterAt(self.claims.clock, renewAt)": "Wake the independent lease writer before its expiry.",
	"harness_session_standing.go:take:<-self.taking":                               "Give the next request for the claim its turn.",
	"harness_session_standing.go:take:<-operation.Done()":                          "The request for the claim before this one took as long as this one may.",
	"harness_session_standing.go:awaitHeld:<-changed":                              "Relay a change of the claim's standing into K-144, or into an action's one look at it.",
	"harness_session_standing.go:awaitHeld:<-late":                                 "End that relay at K-144's deadline, or after the time of one request.",
	"harness_session_standing.go:awaitHeld:<-ctx.Done()":                           "Cancel that relay when its waiter settles.",
	"harness_session_standing.go:awaitHeld:<-self.ctx.Done()":                      "End that relay when the session is lost or closed.",
	"harness_session_standing.go:keep:<-self.ctx.Done()":                           "Stop the lease service of an own session when it is lost or closed.",
	"harness_session_standing.go:keep:<-self.vault.swapped":                        "An enrollment change terminates the former lease writer.",
	"harness_session_standing.go:keep:<-self.asked":                                "Reckon the lease service's next request anew after another's answer.",
	"harness_session_standing.go:keep:<-due":                                       "Wake the lease service to renew the claim, to ask again while offline, or to give it up while nothing works.",
	"harness_session_lease.go:release:<-self.done":                                 "Join the canceled writer before releasing its last signed version.",
	"harness_serve.go:start:service.reopening.Wait()":                              "Join the canceled enclave service's recovery worker after detaching its role.",
	"harness_session_claim_e2e.go:Interrupt:<-self.held.done":                      "The isolated DEC-6 fixture joins the interrupted renewal service.",
	"harness_session_claim_e2e.go:Interrupt:<-ctx.Done()":                          "The fixture can cancel teardown without publishing a release.",

	"harness_session_moved.go:awaitAsked:<-changed":         "What a reopened agent starts by itself waits for the claim's first answer, and holds no turn.",
	"harness_session_moved.go:awaitAsked:<-ctx.Done()":      "Cancel that wait when the agent closes.",
	"harness_session_moved.go:awaitAsked:<-self.ctx.Done()": "End that wait when the session is lost or closed.",
	"harness_session_moved.go:followLost:<-ctx.Done()":      "Stop following a lost session when the Harness closes.",
	"harness_session_moved.go:followLost:<-ClockAfterAt(self.clock, self.clock.Now().Add(self.settings.SessionClaimAskAgainAfter))": "Look again at who has a lost session. No run waits for it.",
	"harness_session_rest.go:rest:<-operation.Done()":    "A request for the claim before this one takes too long to give the claim up now.",
	"harness_session_rest.go:restIdle:resting.Wait()":    "Join the requests that give idle sessions up as the app leaves the screen, each with its own limit.",
	"harness_session_old_run.go:followAway:<-ctx.Done()": "Stop reading on in an old run when the agent closes.",
	"harness_session_old_run.go:followAway:<-ClockAfterAt(self.harness.clock, self.harness.clock.Now().Add(self.harness.settings.SessionClaimRenewAfter))": "Read on in the run of a device that was away. A request that it changes waits in its own row.",
	"harness.go:Close:self.followers.Wait()": "Join the canceled followers of lost sessions before the shared resources close.",

	"harness_subagent_remote.go:Wait:self.watch.Wait(ctx, timeout)":                                                     "The MCP call's wait for a subagent on another device, as for one here.",
	"harness_subagent_remote.go:awaitCarriedStatus:<-ctx.Done()":                                                        "The connected harness gave up its MCP call that starts a subagent on another device.",
	"harness_subagent_remote.go:awaitCarriedStatus:<-self.lifeCtx.Done()":                                               "The agent that stands for the subagent was closed before its device was asked.",
	"harness_subagent_remote.go:awaitCarriedStatus:<-self.harness.clock.After(self.harness.settings.WorkEventInterval)": "Pace the looks at the agent's own status, which the other device reads. No run waits for it.",
	"harness_subagent_remote.go:Steer:<-say.done":                                                                       "The steer's approval is used up once the other device has the text or the link to it ends. No run waits for it.",
	"harness_subagent_remote.go:Stop:<-self.finished":                                                                   "The connected harness's stop joins the canceled link to the other device.",
	"harness_subagent_remote.go:Stop:<-ctx.Done()":                                                                      "The connected harness gave up its MCP call for the stop.",

	"harness_agent.go:closeAgent:self.jobs.workers.Wait()":       "Join tool workers after lifetime cancellation before reclaiming the workspace.",
	"harness_agent.go:closeAgent:self.summaries.Wait()":          "Join the canceled provisional summary after the owning turn has stopped.",
	"harness_job.go:runJobCall:<-job.foreground":                 "Receive the single tool result or K-21 and K-23 job receipt after admission.",
	"harness_agent_wait.go:harnessAwaitTargets:group.Wait()":     "Join K-32 target listeners after cancellation.",
	"harness_agent_wait.go:harnessAwaitTargets:<-watches.Done()": "Cancel a detached K-32 listener when the waiter settles.",
	"harness_agent_wait.go:harnessAwaitTargets:<-target.idle":    "Relay one target into the aggregate K-32 condition.",
	"harness_turn_route.go:startHedge:<-hedgeCtx.Done()":         "Release a separately admitted hedge if its original stream won.",
	"harness_turn_route.go:race:<-ctx.Done()":                    "Cancel the K-5 stream and its pending alternate admission.",
	"harness_turn_route.go:race:<-alarm":                         "Relay the K-5 deadline action to the first token race.",
	"harness_turn_route.go:race:<-pending":                       "Join the alternate admission while relaying K-5 first tokens.",
	"harness_turn_route.go:race:<-first.events":                  "Relay first-provider stream events into the K-5 decision.",
	"harness_turn_route.go:race:<-competing":                     "Relay second-provider stream events into the K-5 decision.",
	"harness_host.go:reopenHosted:<-self.hostSet":                "A start on a phone reopens the runs once the app has said where their folders are. No agent stands yet.",
	"harness_host.go:reopenHosted:<-ctx.Done()":                  "The Harness closed before the app set its host.",
	"harness_session_rest.go:rest:<-self.taking":                 "The call gives back the turn that it holds, so this receive never blocks.",
	"harness_settings_confirm.go:awaitSettings:<-waitCtx.Done()": "End the poll of the models' key when the agent's own wait for it, which has its row, ends.",
	"harness_settings_confirm.go:awaitSettings:<-ClockAfterAt(self.harness.clock, self.harness.clock.Now().Add(max(self.harness.settings.SettingsPollInterval, time.Second)))": "The time between two looks at the models' key, under the agent's own wait for it.",
	"harness_subagent.go:Wait:<-ctx.Done()":                                    "The connected harness gave up its MCP call for a subagent's progress.",
	"harness_subagent.go:Wait:<-changed":                                       "Answer a connected harness's MCP call once its subagent has news. No run waits for it.",
	"harness_subagent.go:Wait:<-clockOrReal(self.clock).After(timeout)":        "The time that the connected harness gave its MCP call for a subagent's progress.",
	"harness_trial.go:runHarnessTrial:<-runCtx.Done()":                         "The trial ended before its limit, so its watch ends.",
	"harness_trial.go:runHarnessTrial:<-clock.After(left)":                     "A trial's limit, which ends its run. The run doesn't wait on it.",
	"harness_trial.go:runHarnessTrial:<-watch":                                 "Join the canceled watch of a trial's limit before its result is read.",
	"harness_trial.go:runHarnessTrial:router.relays.Wait()":                    "Join the canceled relays of a trial's calls before their cost is added up.",
	"harness_trial.go:inferObserved:<-callCtx.Done()":                          "A call that nobody reads any more is drained for its usage.",
	"harness_wait_drop.go:followDrops:<-ctx.Done()":                            "Stop following other devices' Drops when the Harness closes.",
	"harness_wait_drop.go:followDrops:<-heard":                                 "Look when another device's Drop may have come. No run waits for it.",
	"harness_wait_drop.go:followDrops:<-again":                                 "The time before a Drop that failed is tried again. No run waits for it.",
	"harness_kept_folder.go:interrupt:<-done":                                  "Join the canceled saves of kept folders before an erase or a close takes the folders. No agent has one.",
	"harness_kept_folder.go:saveKeptFolders:<-ctx.Done()":                      "End the saves of kept folders at a close or an erase.",
	"harness_kept_folder.go:saveKeptFolders:<-again":                           "Another folder was kept, or a session ended, so the next try goes now.",
	"harness_kept_folder.go:saveKeptFolders:<-self.clock.After(wait)":          "The time between two tries for the folders of sessions that ended.",
	"harness_hosts_run.go:close:self.workers.Wait()":                           "Join scheduled host samples after cancelling the prompt and stopping its timer.",
	"harness_host_prefetch.go:prefetchBuild:worker.Wait()":                     "Join cancelled read-only cache advice after reaping the one authorized build.",
	"harness_priority.go:harnessPriorityWorker:worker.Wait()":                  "Join the disposable priority thread within the existing tool or inference invocation. K-97 admission has already completed.",
	"harness_pressure.go:close:self.workers.Wait()":                            "Join the interrupted local memory monitor before releasing its operating system handles.",
	"harness_thread.go:close:<-monitor.done":                                   "Join the folder monitor after cancellation during teardown.",
	"agents_work_activity.go:relayInferenceWork:range events":                  "Relay the provider or summary stream until its terminal receipt.",
	"agents_work_activity.go:relayInferenceWork:relay.Wait()":                  "Join the provider or summary stream before reading the terminal receipt.",
	"harness_turn.go:call:stream.waitingCalls.Wait()":                          "Join K-20 event publications after receiving the response.",
	"harness_agent.go:closeAgent:self.parkedWorkers.Wait()":                    "Join approved actions before deleting the workspace.",
	"harness_wait.go:renderHarnessWait:event.Wait()":                           "Decode the event record without waiting.",
	"harness.go:run:<-self.queue.Wake()":                                       "The event dispatcher sleeps between publications.",
	"harness.go:run:<-self.done":                                               "Unsubscribe ends the dispatcher.",
	"harness.go:run:<-self.graceful":                                           "Drain publications at shutdown.",
	"harness_agent.go:WaitForIdle:<-idle":                                      "The public observer waits for a prompt. Native agent_wait has its own row.",
	"harness_agent.go:WaitForIdle:<-ctx.Done()":                                "Caller cancellation of the public observer.",
	"harness_agent.go:closeAgent:<-idle":                                       "Teardown joins the agent before deleting its workspace.",
	"harness_agent.go:waitWorkClosed:<-done":                                   "Teardown joins the final work publication.",
	"harness_daemon.go:harnessDaemonMethods:<-read.changed":                    "An external listener long-polls its event cursor.",
	"harness_daemon.go:harnessDaemonMethods:<-timeout":                         "Long-poll expiry returns the current cursor.",
	"harness_daemon.go:harnessDaemonMethods:<-call.SessionDone":                "The client closed its subscription.",
	"harness_daemon.go:harnessDaemonMethods:<-ctx.Done()":                      "The listener canceled its long poll.",
	"harness_daemon_work.go:compact:<-compaction.done":                         "The app asks how its compaction ended. The compaction runs outside the call, under its own rows.",
	"harness_daemon_work.go:compact:<-timeout":                                 "Long-poll expiry answers that it still runs, and the app asks again.",
	"harness_daemon_work.go:compact:<-ctx.Done()":                              "The app canceled its long poll. The compaction goes on.",
	"harness_daemon_work.go:startCompaction:<-call.SessionDone":                "Keep an ended compaction's result until the session that asked for it closes.",
	"harness_daemon_work.go:watch:<-session":                                   "Stop the session's watches once it closes.",
	"harness_daemon_work.go:next:<-ClockAfterAt(clock, nextReadAt)":            "Pace the app's long poll of a run at the interval of its work reports.",
	"harness_daemon_work.go:next:<-timeout":                                    "Long-poll expiry answers with no newer state.",
	"harness_daemon_work.go:next:<-self.session":                               "The app closed the session that long-polls the run.",
	"harness_daemon_work.go:next:<-ctx.Done()":                                 "The app canceled its long poll of the run.",
	"harness_device_link.go:permit:<-ctx.Done()":                               "The app canceled its call while another of its connection's stood at the person's prompt. No run waits on it.",
	"harness_device_link.go:permit:<-self.turn":                                "The call gives back the turn that it holds, so this receive never blocks.",
	"harness_device_link.go:whileOpen:<-open.Done()":                           "A permission that ended releases its watcher.",
	"harness_device_link.go:whileOpen:<-closed":                                "The daemon's sidecar closed, which ends the permission and its links.",
	"harness_device_link.go:whileOpen:<-changed":                               "A locked keychain ends the permission and its links.",
	"harness_device_link.go:recordLink:<-session.closed":                       "The background watcher records the end of a link to another device.",
	"harness_enclave_timeout.go:own:process.Wait()":                            "The process reaper owns operating-system cleanup, even after cancellation.",
	"harness_enclave_timeout.go:own:<-exited":                                  "Reap the exited command and both streams.",
	"harness_enclave_timeout.go:own:<-self.stop":                               "The process owner must kill the command before reaping.",
	"harness_instructions.go:harnessInstructionsContext:<-instanceChanged":     "Revocation cancels a read.",
	"harness_instructions.go:harnessInstructionsContext:<-followerChanged":     "Revocation cancels a read.",
	"harness_instructions.go:harnessInstructionsContext:<-lifetime.Done()":     "The replica closed.",
	"harness_instructions.go:harnessInstructionsContext:<-self.ctx.Done()":     "The device closed.",
	"harness_instructions.go:harnessInstructionsContext:<-operationCtx.Done()": "A finished read releases its watcher.",
	"harness_launch.go:releaseWorkSlot:<-slots":                                "The caller owns a slot, so this receive never blocks.",
	"harness_rpc.go:read:<-changed":                                            "Backpressure in the in-process attach pipe.",
	"harness_rpc.go:write:<-changed":                                           "Backpressure in the in-process attach pipe.",
	"harness_rpc_server.go:ServeManage:<-closed":                               "Close the management transport before returning.",
	"harness_view_log.go:attachSession:<-session":                              "The background watcher detaches views on session close.",
	"harness_view_log.go:harnessViewStandingOf:event.Wait()":                   "Decode the event record without waiting.",
	"harness_view_watch.go:await:<-read.changed":                               "A view in this process long-polls its event cursor. No run waits on it.",
	"harness_view_watch.go:await:<-timeout":                                    "Long-poll expiry returns the current cursor.",
	"harness_view_watch.go:await:<-ctx.Done()":                                 "The view canceled its long poll.",
	"harness_work.go:wait:<-active":                                            "Teardown joins the final publication.",
	"harness_record_queue.go:addExpected:<-full":                               "The run's own full queue to the record: its disk is behind, and a write that fails still ends (§53.3).",
	"harness_record_queue.go:wait:<-ctx.Done()":                                "A canceled call stops waiting for its run's record.",
	"harness_record_queue.go:wait:<-changed":                                   "The run's own writes to the disk, which each step waited for before they had a queue (IC-19, §53.3).",
	"harness_record_sent.go:recordUntil:<-ctx.Done()":                          "The device giving a session's claim up sets how long it asks the record for.",
	"harness_record_sent.go:recordUntil:<-done":                                "The record's own push, asked for before a session's claim is given up. It is no agent's call (§7.10).",
	"harness_tool_early.go:keepAside:self.finished.Wait()":                     "Join the read worker before preserving its output.",
	"harness_tools_run.go:runTools:group.Wait()":                               "Join all dispatched workers before recording results.",
	"harness_tools_run.go:runTools:read.finished.Wait()":                       "Join reads started during streaming.",
	"harness_tools_run.go:runTools:early[i].finished.Wait()":                   "Join early reads before recording ordered turn edits.",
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
		lifecycle := harnessLifecycleWaits(path, fileSet, fn)
		polls := map[ast.Node]bool{}
		// A range over a channel contains an implicit receive. Inspect the
		// declaration too, so this covers both parameters and local channels.
		channels := map[string]bool{}
		ast.Inspect(fn, func(node ast.Node) bool {
			var expression string
			switch typed := node.(type) {
			case *ast.Field:
				if _, channel := typed.Type.(*ast.ChanType); channel {
					for _, name := range typed.Names {
						channels[name.Name] = true
					}
				}
				return true
			case *ast.ValueSpec:
				if _, channel := typed.Type.(*ast.ChanType); channel {
					for _, name := range typed.Names {
						channels[name.Name] = true
					}
				}
				return true
			case *ast.AssignStmt:
				for i, value := range typed.Rhs {
					call, ok := value.(*ast.CallExpr)
					if !ok || supportLogExpressionName(call.Fun) != "make" || len(call.Args) == 0 {
						continue
					}
					if _, channel := call.Args[0].(*ast.ChanType); channel {
						channels[astExpressionText(fileSet, typed.Lhs[i])] = true
					}
				}
				return true
			case *ast.RangeStmt:
				name := astExpressionText(fileSet, typed.X)
				if !channels[name] {
					return true
				}
				expression = "range " + name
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
				return true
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
			if expression == "" {
				expression = astExpressionText(fileSet, node)
			}
			key := path + ":" + fn.Name.Name + ":" + expression
			if !lifecycle[node] && harnessWaitExceptions[key] == "" {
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
		if file.isTest || file.packageName != "." || (!strings.HasPrefix(path, "harness") && path != "agents_work_activity.go") {
			continue
		}
		findings = append(findings, harnessWaitFindings(path, file.fileSet, file.syntax)...)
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
	findings := harnessWaitFindings(path, files, file)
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
		findings := harnessWaitFindings(candidate, files, file)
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
	findings := harnessWaitFindings(path, files, file)
	body := strings.Join(findings, "\n")
	if len(findings) != 2 || !strings.Contains(body, "task.Wait() in start") ||
		!strings.Contains(body, "service.reopening.Wait() in turn") {
		t.Fatalf("unexpected lifecycle findings %v", findings)
	}
}

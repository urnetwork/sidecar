// The Harness's wait checks (DESIGN-COMPUTE §34.5, §28.7; INTEGRATION.md's PAR-14), over sources and design text the
// caller read, so check/'s vet suite, the root package's register test and the end-to-end test hold the code to one
// reading: BlockingFindings is the vet analyzer, Rows reads Appendix K, ReadCode the code's waits, and RowFindings,
// CallFindings and StaleFindings hold one to the other. It imports nothing of ur's.
package harnesswaits

import (
	"fmt"
	"go/ast"
	"go/format"
	"go/token"
	"slices"
	"strings"
)

// Exceptions bind one operation to a specific file and function. A second receive
// added to the function still needs its own reason.
var Exceptions = map[string]string{
	"harness_attached_daemon.go:DaemonRunsMethods:<-call.SessionDone":                                                   "Revoke the app control when its daemon session disconnects.",
	"harness_attached_daemon.go:DaemonRunsMethods:<-ctx.Done()":                                                         "A completed control call releases its disconnect watcher.",
	"harness_attached_keychain.go:awaitKeychainOpen:<-self.ctx.Done()":                                                  "This device's network ends the host's wait for its keychain.",
	"harness_attached_keychain.go:awaitKeychainOpen:<-instanceChanged":                                                  "The host of a connected harness's session hears of the unlock beside it. No run, agent or call waits, and a computer may stand locked for days.",
	"harness_attached_keychain.go:awaitKeychainOpen:<-changed":                                                          "The same for the network's own lock.",
	"harness_memory.go:keepMemory:<-kept":                                                                               "What an answered run learned is written, for MemoryKeepTimeout at most.",
	"harness_memory.go:keepMemory:<-expired":                                                                            "Past that the write goes on behind the run, which never waits for the store.",
	"harness_memory.go:keepMemory:<-ctx.Done()":                                                                         "A stop ends that write.",
	"harness_mentor_limit.go:endMentorAsk:<-ask.done":                                                                   "The next prompt cancels the mentor's limit question, and its goroutine ends without the person.",
	"harness_plan_first.go:reviewPlan:<-self.planCard.answered":                                                         "Join the plan card's own K-96 wait, which its answer, Stop or the run's deadline ends.",
	"harness_session_lease.go:maintain:<-self.ctx.Done()":                                                               "Stop the lease service on cancellation even while the session is idle.",
	"harness_session_lease.go:maintain:<-self.vault.swapped":                                                            "An enrollment change terminates the former lease writer.",
	"harness_session_lease.go:maintain:<-renew":                                                                         "Wake the independent lease writer before its expiry.",
	"harness_session_lease.go:maintain:<-self.asked":                                                                    "Read the claim again beside a turn, which goes on meanwhile.",
	"harness_session_lease.go:maintain:<-moved":                                                                         "Renew as the link to the store's holder returns, while the run goes on.",
	"harness_session_lease.go:release:<-self.done":                                                                      "Join the canceled writer before releasing its last signed version.",
	"harness_subagent_remote.go:Wait:self.watch.Wait(ctx, timeout)":                                                     "The MCP call's wait for a subagent on another device, as for one here.",
	"harness_subagent_remote.go:awaitCarriedStatus:<-ctx.Done()":                                                        "The connected harness gave up its MCP call that starts a subagent on another device.",
	"harness_subagent_remote.go:awaitCarriedStatus:<-self.lifeCtx.Done()":                                               "The agent that stands for the subagent was closed before its device was asked.",
	"harness_subagent_remote.go:awaitCarriedStatus:<-self.harness.clock.After(self.harness.settings.WorkEventInterval)": "Pace the looks at the agent's own status, which the other device reads. No run waits for it.",
	"harness_subagent_remote.go:Steer:<-say.done":                                                                       "The steer's approval is used up once the other device has the text or the link to it ends. No run waits for it.",
	"harness_subagent_remote.go:Stop:<-self.finished":                                                                   "The connected harness's stop joins the canceled link to the other device.",
	"harness_subagent_remote.go:Stop:<-ctx.Done()":                                                                      "The connected harness gave up its MCP call for the stop.",
	"harness_subagent.go:Wait:<-ctx.Done()":                                                                             "An MCP caller's bounded poll of its run ends with the caller. A Harness agent's own harness_run_wait is K-40.",
	"harness_subagent.go:Wait:<-changed":                                                                                "The MCP caller reads the run's next progress; the run's own waits have their rows.",
	"harness_subagent.go:Wait:<-clockOrReal(self.clock).After(timeout)":                                                 "The MCP caller's poll answers the progress so far.",
	"harness_tool_evs.go:harnessReadForJob:<-readCtx.Done()":                                                            "A stopped K-28 read asks the store no more.",
	"harness_tool_evs.go:harnessReadForJob:<-harness.clock.After(interval)":                                             "Pace a K-28 read's attempts at a hosted store.",
	"harness_tool_evs.go:harnessReadForJob:<-answered":                                                                  "Join the K-28 read, answered or canceled, before its bytes are read.",
	"harness_question_thread.go:closeThread:<-others":                                                                   "Join the caller who already closes the question's threads, which this device writes. The person has answered or the agent took the question back, so nobody is waited for.",
	"harness_question_thread.go:closeThread:<-ctx.Done()":                                                               "The run's end or a stop leaves that close to who began it.",
	"harness_serve.go:start:service.reopening.Wait()":                                                                   "Join the canceled enclave service's recovery worker after detaching its role.",
	"harness_session_claim_e2e.go:Interrupt:<-self.held.done":                                                           "The isolated DEC-6 fixture joins the interrupted renewal service.",
	"harness_session_claim_e2e.go:Interrupt:<-ctx.Done()":                                                               "The fixture can cancel teardown without publishing a release.",
	"harness_container_process_testhooks.go:Wait:self.cmd.Wait()":                                                       "Reap a case's own container process for the tool call that owns its wait.",
	"harness_compact_testhooks.go:HarnessAwaitSummaryForTest:<-running.ahead.done":                                      "A case joins the prepared summary between prompts, when no turn waits.",
	"harness_compact_testhooks.go:HarnessAwaitSummaryForTest:<-ctx.Done()":                                              "The case's own bound on that join.",

	"harness_config_act.go:harnessConfigAct:<-clock.After(settings.ConfigWriteMovedInterval)": "Pace a person's own write of a setting while the network's config moves on under it. Only their terminal or app writes one, and no run waits.",
	"harness_config_act.go:harnessConfigAct:<-locked":                                         "The app's or the daemon's lock ends that write.",
	"harness_config_act.go:harnessConfigAct:<-timeout":                                        "Past ConfigWriteMovedTimeout the person hears that their device still takes in a change.",
	"harness_config_act.go:harnessConfigAct:<-ctx.Done()":                                     "The person's command ends its write.",

	"harness_workspace_watch.go:followFiles:<-ctx.Done()":                               "The workspace's end stops the watcher of what other programs put into it, which runs beside the agent.",
	"harness_workspace_watch.go:followFiles:<-repair":                                   "Pace that watcher's whole rescans.",
	"harness_workspace_watch.go:followFiles:<-events.pending":                           "Hear the host's next file events there. No call waits for them.",
	"harness_workspace_watch.go:followFiles:<-clock.After(settings.FolderRefreshDelay)": "Take the events that come together for one scan.",
	"harness_workspace_watch.go:followFiles:<-done":                                     "Join the canceled watcher before its workspace goes.",

	"harness_agent.go:closeAgentWhere:self.jobs.workers.Wait()":                "Join tool workers after lifetime cancellation before reclaiming the workspace.",
	"harness_agent.go:closeAgentWhere:self.summaries.Wait()":                   "Join the canceled provisional summary after the owning turn has stopped.",
	"harness_cache_pause.go:renewWhileParked:<-ctx.Done()":                     "A background renewal of a settled run hears that its parked K-29 approval or its job ended.",
	"harness_cache_pause.go:renewWhileWaiting:<-answering":                     "The cache renewal beside a registered wait hears that the answer which asked for the call has ended.",
	"harness_cache_pause.go:renewWhileWaiting:<-child.Done()":                  "That renewal hears that the registered wait it runs beside has ended.",
	"harness_outcome.go:outcome:checks.Wait()":                                 "Join the checks once K-93 settles, before the workspace can be reclaimed.",
	"harness.go:Close:self.copyCloses.Wait()":                                  "Join the finished writers' copies as they close, before the Harness releases what they use.",
	"harness.go:Close:self.hostSaves.Wait()":                                   "Join canceled host status writes before the Harness releases its jobserver.",
	"harness_job.go:runJobCall:<-job.foreground":                               "Receive the single tool result or K-21 and K-23 job receipt after admission.",
	"harness_agent_wait.go:harnessAwaitTargets:group.Wait()":                   "Join K-32 target listeners after cancellation.",
	"harness_agent_wait.go:harnessAwaitTargets:<-watches.Done()":               "Cancel a detached K-32 listener when the waiter settles.",
	"harness_agent_wait.go:harnessAwaitTargets:<-target.idle":                  "Relay one target into the aggregate K-32 condition.",
	"harness_turn_route.go:startHedge:<-hedgeCtx.Done()":                       "Release a separately admitted hedge if its original stream won.",
	"harness_turn_route.go:race:<-ctx.Done()":                                  "Cancel the K-5 stream and its pending alternate admission.",
	"harness_turn_route.go:race:<-alarm":                                       "Relay the K-5 deadline action to the first token race.",
	"harness_turn_route.go:race:<-pending":                                     "Join the alternate admission while relaying K-5 first tokens.",
	"harness_turn_route.go:race:<-first.events":                                "Relay first-provider stream events into the K-5 decision.",
	"harness_turn_route.go:race:<-competing":                                   "Relay second-provider stream events into the K-5 decision.",
	"harness_hosts_run.go:close:self.workers.Wait()":                           "Join scheduled host samples after cancelling the prompt and stopping its timer.",
	"harness_deadline_idle.go:close:self.active.Wait()":                        "Join the canceled helper of idle cores before its clones go.",
	"harness_host_prefetch.go:prefetchBuild:worker.Wait()":                     "Join cancelled read-only cache advice after reaping the one authorized build.",
	"harness_host_help.go:helpWhileWaiting:worker.Wait()":                      "Join the canceled read of the agent's own files, at most one block and lifted to the turn's priority, once the model has answered.",
	"harness_remote_child.go:end:<-self.done":                                  "Join the canceled child's link before its step starts elsewhere. The cancel ends every read of that link.",
	"harness_host_command_place.go:commandTargets:readers.Wait()":              "Join one capacity read of each enclave a command names, all at once and each bounded, before K-97 or K-98 waits for room.",
	"harness_host_command_place.go:watchCommandHosts:<-due":                    "Pace the capacity reads beside the command's own registered K-97 or K-98 wait.",
	"harness_host_command_place.go:watchCommandHosts:<-watch.Done()":           "End those reads once the command has its host or stopped.",
	"harness_host_command_place.go:watchCommandHosts:workers.Wait()":           "Join the canceled read before the command goes on.",
	"harness_priority.go:run:worker.Wait()":                                    "Join the disposable priority thread within the existing tool or inference invocation. K-97 admission has already completed.",
	"harness_priority.go:run:other.Wait()":                                     "Join the second disposable thread the same invocation runs on where the first one is the process's main thread.",
	"harness_pressure.go:close:self.workers.Wait()":                            "Join the interrupted local memory monitor before releasing its operating system handles.",
	"harness_thread.go:close:<-monitor.done":                                   "Join the folder monitor after cancellation during teardown.",
	"harness_remote_request.go:stand:<-self.turn":                              "Give back the turn of a person's own request to manage another device's agents. Only their terminal or app asks, and no run waits.",
	"harness_remote_request.go:stand:<-ctx.Done()":                             "The person's command ends its wait for the request before it.",
	"harness_thread.go:close:self.openings.Wait()":                             "Join the canceled reads of starts' open threads during teardown.",
	"harness_thread.go:close:self.kept.Wait()":                                 "Join the canceled saves of closed runs' workspaces during teardown.",
	"agents_work_activity.go:relayInferenceWork:range events":                  "Relay the provider or summary stream until its terminal receipt.",
	"agents_work_activity.go:relayInferenceWork:relay.Wait()":                  "Join the provider or summary stream before reading the terminal receipt.",
	"harness_turn.go:call:stream.waitingCalls.Wait()":                          "Join K-20 event publications after receiving the response.",
	"harness_agent.go:startPromptOn:<-start.settledSaid":                       "A kept prompt's caller waits for the settled run's agent_settled, so the events it follows begin after it.",
	"harness_agent.go:startPromptOn:<-start.idle":                              "That run ended first: nothing more is to come before the prompt's own events.",
	"harness_agent.go:startPromptOn:<-ctx.Done()":                              "The caller gives up that wait; the kept prompt stays.",
	"harness_agent.go:awaitLeft:<-idle":                                        "A prompt that isn't kept waits until the settled run, which only leaves, is gone.",
	"harness_agent.go:awaitLeft:<-ctx.Done()":                                  "Give up that wait with the prompt that asked for it.",
	"harness_agent.go:Compact:<-pressed.done":                                  "A person's second press joins the summary that works, whose own call waits under K-25. No agent waits.",
	"harness_agent.go:Compact:<-ctx.Done()":                                    "The end of that press's app or terminal, which leaves the summary to the first.",
	"harness_agent.go:closeAgentWhere:self.parkedWorkers.Wait()":               "Join approved actions before deleting the workspace.",
	"harness_wait_outside.go:waitForWork:<-done":                               "Join work once its registered wait has ended and its context with it.",
	"harness_wait.go:renderHarnessWait:event.Wait()":                           "Decode the event record without waiting.",
	"harness.go:run:<-self.done":                                               "Unsubscribe ends the dispatcher.",
	"harness.go:run:<-self.graceful":                                           "Drain publications at shutdown.",
	"harness_agent.go:WaitForIdle:<-idle":                                      "The public observer waits for a prompt. Native agent_wait has its own row.",
	"harness_agent.go:WaitForIdle:<-ctx.Done()":                                "Caller cancellation of the public observer.",
	"harness_agent.go:closeAgentWhere:<-idle":                                  "Teardown joins the agent before deleting its workspace.",
	"harness_agent.go:waitWorkClosed:<-done":                                   "Teardown joins the final work publication.",
	"harness_daemon.go:harnessDaemonMethods:<-read.changed":                    "An external listener long-polls its event cursor.",
	"harness_daemon.go:harnessDaemonMethods:<-timeout":                         "Long-poll expiry returns the current cursor.",
	"harness_daemon.go:harnessDaemonMethods:<-call.SessionDone":                "The client closed its subscription.",
	"harness_daemon.go:harnessDaemonMethods:<-ctx.Done()":                      "The listener canceled its long poll.",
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
	"harness_work.go:wait:<-active":                                            "Teardown joins the final publication.",
	"harness_tool_early.go:keepAside:self.finished.Wait()":                     "Join the read worker before preserving its output.",
	"harness_tools_run.go:runTools:group.Wait()":                               "Join all dispatched workers before recording results.",
	"harness_tools_run.go:runTools:read.finished.Wait()":                       "Join reads started during streaming.",
	"harness_tools_run.go:runTools:early[i].finished.Wait()":                   "Join early reads before recording ordered turn edits.",

	"harness_driven.go:run:process.Wait()":                "The process reaper owns the driven harness's end, whoever ends it.",
	"harness_driven.go:Close:<-self.done":                 "Join the harness, killed where it has not left within StopTimeout, before its agent closes.",
	"harness_driven.go:await:<-ended":                     "A driven harness's turn is its agent at work, not a wait: a prompt that holds it is K-124.",
	"harness_driven.go:await:<-self.done":                 "The harness's own end ends its turn.",
	"harness_driven.go:await:<-ctx.Done()":                "Stop or the run's limit ends the turn at the harness.",
	"harness_driven.go:await:<-turn.failed":               "A record that failed ends the turn at the harness.",
	"harness_driven.go:await:<-late":                      "Past StopTimeout a harness that was asked to stop is killed.",
	"harness_driven.go:answer:<-self.answers":             "An answer that was written frees its own place, and never waits for it.",
	"harness_driven.go:answer:<-self.over.Done()":         "A harness that reads no answer is killed after StopTimeout, and then read to its end. No agent waits here.",
	"harness_driven_claude.go:open:<-answered":            "The harness's own handshake as it starts, within StartTimeout. No run is open yet.",
	"harness_driven_claude.go:open:<-self.driven.done":    "The harness's end ends that handshake.",
	"harness_driven_claude.go:open:<-ctx.Done()":          "StartTimeout or the caller ends that handshake.",
	"harness_driven_codex.go:ask:<-answered":              "The harness's own handshake as it starts, within StartTimeout. No run is open yet.",
	"harness_driven_codex.go:ask:<-self.driven.done":      "The harness's end ends that handshake.",
	"harness_driven_codex.go:ask:<-ctx.Done()":            "StartTimeout or the caller ends that handshake.",
	"harness_driven_turn.go:finish:self.asking.Wait()":    "Join the canceled K-124 prompts' records before the turn's end is written.",
	"harness_remote_resume.go:resume:<-next.closed":       "The resumed session's end releases what it held, behind the view.",
	"harness_remote_watch_receive.go:leave:<-self.tailed": "Join the canceled tail, so none of its events follow the subscription's end.",

	"harness_remote_management.go:Close:<-self.gone":                                             "The last view of another device ended its link and any dial, and leaves once the host let it go.",
	"harness_remote_turn.go:turn:<-turn.ready":                                                   "Give the next call to another device its turn on their one link.",
	"harness_remote_turn.go:turn:<-ctx.Done()":                                                   "The caller gave up before its turn on the link.",
	"harness_remote_turn.go:turn:<-late":                                                         "A turn that doesn't come within the time of a new link is given up. A Stop has no such limit.",
	"harness_session_standing.go:take:<-self.taking":                                             "Give the next request for the claim its turn.",
	"harness_session_standing.go:take:<-operation.Done()":                                        "The request for the claim before this one took as long as this one may.",
	"harness_session_standing.go:awaitHeld:<-changed":                                            "Relay a change of the claim's standing into K-144, or into an action's one look at it.",
	"harness_session_standing.go:awaitHeld:<-late":                                               "End that relay at K-144's deadline, or after the time of one request.",
	"harness_session_standing.go:awaitHeld:<-ctx.Done()":                                         "Cancel that relay when its waiter settles.",
	"harness_session_standing.go:awaitHeld:<-self.ctx.Done()":                                    "End that relay when the session is lost or closed.",
	"harness_session_standing.go:keep:<-self.ctx.Done()":                                         "Stop the lease service of an own session when it is lost or closed.",
	"harness_session_standing.go:keep:<-self.vault.swapped":                                      "An enrollment change terminates the former lease writer.",
	"harness_session_standing.go:keep:<-self.asked":                                              "Reckon the lease service's next request anew after another's answer.",
	"harness_session_standing.go:keep:<-due":                                                     "Wake the lease service to renew the claim, to ask again while offline, or to give it up while nothing works.",
	"harness_session_moved.go:awaitAsked:<-changed":                                              "What a reopened agent starts by itself waits for the claim's first answer, and holds no turn.",
	"harness_session_moved.go:awaitAsked:<-ctx.Done()":                                           "Cancel that wait when the agent closes.",
	"harness_session_moved.go:awaitAsked:<-self.ctx.Done()":                                      "End that wait when the session is lost or closed.",
	"harness_session_moved.go:followLost:<-ctx.Done()":                                           "Stop following a lost session when the Harness closes.",
	"harness_session_moved.go:followLost:<-ClockAfterAt(self.clock, self.clock.Now().Add(wait))": "Look again at who has a lost session. No run waits for it.",
	"harness_late_card.go:await:<-changed":                                                       "Relay a change of a session's card into K-144, into an action's one look at it, or into a step's first look, which lasts as long as its look at the claim.",
	"harness_late_card.go:await:<-late":                                                          "End that relay at K-144's deadline, or after the time of one request.",
	"harness_late_card.go:await:<-ctx.Done()":                                                    "Cancel that relay when its waiter settles.",
	"harness_late_card.go:writeLateCard:<-changed":                                               "Wake the card's writer as the claim's standing changes. The run goes on beside it.",
	"harness_late_card.go:writeLateCard:<-asked":                                                 "Wake the card's writer for whoever asks for the card. The run goes on beside it.",
	"harness_late_card.go:writeLateCard:<-ClockAfterAt(self.harness.clock, self.harness.clock.Now().Add(self.harness.settings.SessionClaimAskAgainAfter))": "The time between two tries to write a card. No run waits for it.",
	"harness_late_card.go:writeLateCard:<-self.lifeCtx.Done()": "Stop the card's writer when its agent closes.",
	"harness_session_rest.go:rest:<-operation.Done()":          "A request for the claim before this one takes too long to give the claim up now.",
	"harness_session_rest.go:restIdle:resting.Wait()":          "Join the requests that give idle sessions up as the app leaves the screen, each with its own limit.",
	"harness_session_old_run.go:followAway:<-ctx.Done()":       "Stop reading on in an old run when the agent closes.",
	"harness_session_old_run.go:followAway:<-ClockAfterAt(self.harness.clock, self.harness.clock.Now().Add(self.harness.settings.SessionClaimRenewAfter))": "Read on in the run of a device that was away. A request that it changes waits in its own row.",
	"harness.go:Close:self.followers.Wait()":                     "Join the canceled followers of lost sessions before the shared resources close.",
	"harness_host.go:reopenHosted:<-self.hostSet":                "A start on a phone reopens the runs once the app has said where their folders are. No agent stands yet.",
	"harness_host.go:reopenHosted:<-ctx.Done()":                  "The Harness closed before the app set its host.",
	"harness_session_moved.go:namedOpenAgent:<-self.hostSet":     "A start by name on a phone waits for what the start's reopening waits for. No agent of the name stands yet.",
	"harness_session_moved.go:namedOpenAgent:<-ctx.Done()":       "The start's caller left before the app set its host.",
	"harness_session_rest.go:rest:<-self.taking":                 "The call gives back the turn that it holds, so this receive never blocks.",
	"harness_settings_confirm.go:awaitSettings:<-waitCtx.Done()": "End the poll of the models' key when the agent's own wait for it, which has its row, ends.",
	"harness_settings_confirm.go:awaitSettings:<-ClockAfterAt(self.harness.clock, self.harness.clock.Now().Add(max(self.harness.settings.SettingsPollInterval, time.Second)))": "The time between two looks at the models' key, under the agent's own wait for it.",
	"harness_trial.go:runHarnessTrial:<-runCtx.Done()":                "The trial ended before its limit, so its watch ends.",
	"harness_trial.go:runHarnessTrial:<-clock.After(left)":            "A trial's limit, which ends its run. The run doesn't wait on it.",
	"harness_trial.go:runHarnessTrial:<-watch":                        "Join the canceled watch of a trial's limit before its result is read.",
	"harness_trial.go:runHarnessTrial:router.relays.Wait()":           "Join the canceled relays of a trial's calls before their cost is added up.",
	"harness_trial.go:inferObserved:<-callCtx.Done()":                 "A call that nobody reads any more is drained for its usage.",
	"harness_wait_drop.go:followDrops:<-ctx.Done()":                   "Stop following other devices' Drops when the Harness closes.",
	"harness_wait_drop.go:followDrops:<-heard":                        "Look when another device's Drop may have come. No run waits for it.",
	"harness_wait_drop.go:followDrops:<-again":                        "The time before a Drop that failed is tried again. No run waits for it.",
	"harness_kept_folder.go:interrupt:<-done":                         "Join the canceled saves of kept folders before an erase or a close takes the folders. No agent has one.",
	"harness_kept_folder.go:saveKeptFolders:<-ctx.Done()":             "End the saves of kept folders at a close or an erase.",
	"harness_kept_folder.go:saveKeptFolders:<-again":                  "Another folder was kept, or a session ended, so the next try goes now.",
	"harness_kept_folder.go:saveKeptFolders:<-self.clock.After(wait)": "The time between two tries for the folders of sessions that ended.",
	"harness.go:run:<-self.queue.Wake()":                              "The event dispatcher sleeps between publications.",
	"harness_daemon_work.go:compact:<-compaction.done":                "The app asks how its compaction ended. The compaction runs outside the call, under its own rows.",
	"harness_daemon_work.go:compact:<-timeout":                        "Long-poll expiry answers that it still runs, and the app asks again.",
	"harness_daemon_work.go:compact:<-ctx.Done()":                     "The app canceled its long poll. The compaction goes on.",
	"harness_daemon_work.go:startCompaction:<-call.SessionDone":       "Keep an ended compaction's result until the session that asked for it closes.",
	"harness_daemon_work.go:watch:<-session":                          "Stop the session's watches once it closes.",
	"harness_daemon_work.go:next:<-ClockAfterAt(clock, nextReadAt)":   "Pace the app's long poll of a run at the interval of its work reports.",
	"harness_daemon_work.go:next:<-timeout":                           "Long-poll expiry answers with no newer state.",
	"harness_daemon_work.go:next:<-self.session":                      "The app closed the session that long-polls the run.",
	"harness_daemon_work.go:next:<-ctx.Done()":                        "The app canceled its long poll of the run.",
	"harness_session_claim.go:project:reads.Wait()":                   "Join the reads of a session list's claims, each of which ends with the list's own time.",
	"harness_device_link.go:permit:<-ctx.Done()":                      "The app canceled its call while another of its connection's stood at the person's prompt. No run waits on it.",
	"harness_device_link.go:permit:<-self.turn":                       "The call gives back the turn that it holds, so this receive never blocks.",
	"harness_device_link.go:harnessWhileOpen:<-open.Done()":           "A permission, or a link to a teammate's session, that ended releases its watcher. No run waits on it.",
	"harness_device_link.go:harnessWhileOpen:<-closed":                "The daemon's sidecar closed, which ends the permission with its links, and a link to a teammate's session.",
	"harness_device_link.go:harnessWhileOpen:<-changed":               "A locked keychain ends the permission with its links, and a link to a teammate's session.",
	"harness_device_link.go:recordHarnessLink:<-session.closed":       "The background watcher records the end of a link to another device, a teammate's too.",
	"harness_view_log.go:harnessViewStandingOf:event.Wait()":          "Decode the event record without waiting.",
	"harness_view_watch.go:await:<-read.changed":                      "A view in this process long-polls its event cursor. No run waits on it.",
	"harness_view_watch.go:await:<-timeout":                           "Long-poll expiry returns the current cursor.",
	"harness_view_watch.go:await:<-ctx.Done()":                        "The view canceled its long poll.",
	"harness_record_queue.go:addExpected:<-full":                      "The run's own full queue to the record: its disk is behind, and a write that fails still ends (§53.3).",
	"harness_record_queue.go:wait:<-ctx.Done()":                       "A canceled call stops waiting for its run's record.",
	"harness_record_queue.go:wait:<-changed":                          "The run's own writes to the disk, which each step waited for before they had a queue (IC-19, §53.3).",
	"harness_record_sent.go:recordUntil:<-ctx.Done()":                 "The device giving a session's claim up sets how long it asks the record for.",
	"harness_record_sent.go:recordUntil:<-done":                       "The record's own push, asked for before a session's claim is given up. It is no agent's call (§7.10).",
}

// Whether the analyzer reads the root package's file of this name: the Harness's own files and the work activity
// that carries its model streams. A test file is never one.
func IsHarnessFile(name string) bool {
	return strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") &&
		(strings.HasPrefix(name, "harness") || name == "agents_work_activity.go")
}

// A nonblocking select's communication clauses poll readiness. Receives inside
// their bodies and nested operands are still checked.
func BlockingFindings(path string, fileSet *token.FileSet, file *ast.File) []string {
	var findings []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil || path == "harness_wait.go" && fn.Name.Name == "Wait" {
			continue
		}
		lifecycle := lifecycleWaits(path, fileSet, fn)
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
					if !ok || calledName(call.Fun) != "make" || len(call.Args) == 0 {
						continue
					}
					if _, channel := call.Args[0].(*ast.ChanType); channel {
						channels[ExpressionText(fileSet, typed.Lhs[i])] = true
					}
				}
				return true
			case *ast.RangeStmt:
				name := ExpressionText(fileSet, typed.X)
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
				name := calledName(typed.Fun)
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
				expression = ExpressionText(fileSet, node)
			}
			key := path + ":" + fn.Name.Name + ":" + expression
			if !lifecycle[node] && Exceptions[key] == "" {
				findings = append(findings, fmt.Sprintf("%s:%d: %s in %s must use Harness.Wait", path, fileSet.Position(node.Pos()).Line, expression, fn.Name.Name))
			}
			return true
		})
	}
	return findings
}

// Prints a canonical expression so lines moving in a file cannot invalidate the reason.
func ExpressionText(fileSet *token.FileSet, node ast.Node) string {
	var b strings.Builder
	if err := format.Node(&b, fileSet, node); err != nil {
		return ""
	}
	return b.String()
}

// The called function's or method's own name, without its receiver.
func calledName(expression ast.Expr) string {
	switch typed := expression.(type) {
	case *ast.Ident:
		return typed.Name
	case *ast.SelectorExpr:
		return typed.Sel.Name
	case *ast.ParenExpr:
		return calledName(typed.X)
	}
	return ""
}

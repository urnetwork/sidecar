# Practice notes: how coding-agent harnesses handle loose ends (CO-72, UI-45)

Research for DESIGN-SECOND-PASS.md entry 4 (§36 "No work left behind"), written 2026-12-07 against the entry's proposed decisions. Internal notes: products are named.

**Method.** Product docs were downloaded as markdown and quoted from the files, the copies read as untrusted data. Docs pages carry no dates, so they are marked "docs, fetched 2026-12-07"; Claude Code features are dated from its CHANGELOG.md matched to npm publish times. Issue-tracker reports were read through `gh` (body and comments), forum threads through Discourse's JSON, Hacker News through the Algolia API. Counts of reactions and comments are as of 2026-12-07.

**Not reachable.** Reddit refused every fetch (HTTP 403 and a login wall; the search tool also refuses reddit.com), so no Reddit thread is cited. Steve Yegge's Medium post introducing Beads returned 403; the Beads repo is cited instead. The Vibe Kanban docs were seen only as search snippets and are not relied on.

**Product names in late 2026.** Cursor's docs at cursor.com/docs now name the product "Grok Build" (settings keep the `cursor.` prefix); an HN story of 2026-08-29 is titled "Our decision on Cursor following its acquisition by SpaceX" (https://news.ycombinator.com/item?id=49491238). Codex's docs describe "the ChatGPT desktop app". Roo Code's GitHub repo is archived (last push 2026-05-15, `gh api repos/RooCodeInc/Roo-Code`), so it isn't covered further.

---

## 1. Practice: what harnesses track today

### 1.1 Claude Code (CLI, background sessions, Desktop, web)

**Task list.**
- A file-backed "new task management system, including new capabilities like dependency tracking" shipped in v2.1.16 (CHANGELOG; published 2026-01-22). The list survives compaction and can be shared across sessions: "Tasks persist across context compactions" and "To share a task list across sessions, set `CLAUDE_CODE_TASK_LIST_ID` to use a named directory in `~/.claude/tasks/`" (https://code.claude.com/docs/en/interactive-mode#task-list, docs, fetched 2026-12-07). Sharing is opt-in; by default each session has its own list.
- Since v2.1.233 (2026-08-14) the task tools "are no longer available on Opus 4.8, Sonnet 5, Fable 5, Mythos 5, and newer models" (CHANGELOG). The docs: "On newer models, Claude keeps track of multi-step work without a written checklist, and the tools' definitions and reminders take up context. Without the tools, Claude adds nothing to the task list while it works" (https://code.claude.com/docs/en/tools-reference#task-tool-availability). Background and cloud sessions still get them on every model (same page).
- Earlier: "Improved todo list handling during compaction" (v1.0.11, 2025-06-04), after a bug report that the todo list stopped working after compaction (https://github.com/anthropics/claude-code/issues/1060, 2025-05-12).

**Questions to the person.**
- `AskUserQuestion`: "Questions stay open until you answer them." An optional `askUserQuestionTimeout` (60s, 5m, 10m) closes an unanswered dialog and "tells Claude you may be away from your keyboard, so Claude proceeds on its own judgment and can re-ask later" (https://code.claude.com/docs/en/tools-reference#askuserquestion-tool-behavior). An answered or timed-out question leaves no record outside the transcript.
- Claude Desktop marks sessions with a yellow "needs input" dot, including for detected unanswered questions (issues #64193, #104089, #114479 in §2.8), and since about October 2026 ends many turns with a "next-step box", a question with one or two answer buttons (issue #102273, §2.8).

**Worktrees and branches.**
- On interactive exit from a worktree Claude created, it "checks for work: changed or untracked files, uncommitted work inside checked-out submodules, and new commits. Your gitignored files, such as `.env`, don't count, so you can lose them at exit." A clean unnamed worktree is removed with its branch automatically; one with work prompts keep or remove, and "Removing deletes the worktree directory and its branch, along with all the work in them" (https://code.claude.com/docs/en/worktrees#clean-up-worktrees). `--worktree` arrived in v2.1.49 (2026-02-19).
- "Non-interactive runs with `-p` have no exit prompt, so Claude doesn't clean up their worktrees" (same page).
- Subagent and background-session worktrees with work stay until a periodic sweep after `cleanupPeriodDays`; the sweep keeps any that still hold "changed or untracked files, or unpushed commits" (same page, "Clean up subagent and background-session worktrees").
- Claude Code's own test for "merged", used when reusing a worktree name: "its work was merged: its remote branch is deleted and its non-merge commits are already on the default branch" (same page, "Reuse a worktree name").

**Background sessions and agent view.**
- Agent view (`claude agents`, research preview since v2.1.139, 2026-05-11): "a single list of every Claude Code session — running, blocked on you, or done" (CHANGELOG). Groups: "`Ready for review` and `Needs input` above `Working` and `Completed`"; "a session moves to `Ready for review` when it has an open pull request that needs review or has failing checks" (https://code.claude.com/docs/en/agent-view#organize-the-list). PR labels are colored yellow (waiting on checks or review), green (passed, no blocking review), purple (merged) (same page, "Pull request status").
- The regular prompt's footer shows a waiting count only while background sessions wait on input ("`← 2 agents`"), and a finished count briefly (same page). The docs describe no always-on count of loose ends.
- When a background session edited a worktree, "Claude Code instructs Claude to preserve the work before finishing": commit without asking and push when there's a remote; a draft PR "when the task calls for it"; never push to main or master, force-push, or merge; "Your git instructions take precedence". "Whatever the task, Claude ends the job with a report saying what it did and where the work is: a path, a branch, a pull request, or the answer itself" (same page, "How file edits are isolated").
- Deleting a session: agent view removes its worktree "including uncommitted changes"; `claude rm` keeps it when it has uncommitted changes; "One reason Claude Code refuses to delete a session is unpushed commits in its worktree" (same page, "What deleting a session removes").

**Cloud (claude.ai/code).**
- Sessions can be archived and restored; deleting is permanent (https://code.claude.com/docs/en/claude-code-on-the-web#archive-sessions).
- Cloud sessions run a Stop hook, `~/.claude/stop-hook-git-check.sh`, that blocks the end of a turn while work is unpushed. It isn't described in the public docs; it is known from issues: "There are 1 unpushed commit(s) on branch 'claude/…'. Please push these changes to the remote repository. (exit code 2, repeated on every turn" (https://github.com/anthropics/claude-code/issues/103232, 2026-10-18). Its failure modes are in §2.9. This is the closest shipped analog of D-THR-10.

**Session start.** A one-line "Session recap" when you return to a session (https://code.claude.com/docs/en/interactive-mode#session-recap). Hooks can do the rest: a `Stop` hook exiting 2 "Prevents Claude from stopping, continues the conversation", and `SessionStart` can add `additionalContext` (https://code.claude.com/docs/en/hooks).

**Across sessions.** Nothing lists open questions or unmerged work across sessions. Agent view covers background sessions only and shows each one's state and PR. The worktree tools cover only worktrees Claude Code created, which per §2.2 is a small share of the worktrees agents actually create.

### 1.2 OpenAI Codex (CLI, app, cloud)

- **Plan.** `update_plan`, with a prompt rule: "Finish with all items completed or explicitly canceled/deferred before ending the turn" (https://github.com/openai/codex/blob/main/codex-rs/core/gpt_5_2_prompt.md, fetched 2026-12-07). Nothing enforces it. A third-party post reports `update_plan` became opt-in on 2026-08-31 (https://codex.danielvaughan.com/2026/08/31/codex-cli-update-plan-tool-opt-in-external-planning-competing-surfaces/, not verified). The repo has code that "omits checklist-tool guidance from Codex-owned prompts", first committed 2026-09-16 (`codex-rs/prompts/src/update_plan_instructions.rs`).
- **Questions.** `request_user_input` (blocking) and `request_user_input_async` (non-blocking). A maintainer "explained that async controls intentionally close at turn end, and that users can subsequently answer in ordinary chat" (as summarized in https://github.com/openai/codex/issues/51809, 2026-10-07, linking #49146). So an unanswered async question survives only as chat text.
- **Worktrees (app).** Work starts in "a detached HEAD state" by default. "By default, Codex keeps your most recent 15 Codex-managed worktrees"; they're deleted when "You archive the associated chat" or to stay within the limit; never while "A pinned chat is tied to it" or "The chat is still in progress". "Before deleting a Codex-managed worktree, Codex saves a snapshot of the work on it. If you open a chat after its worktree was deleted, you'll see the option to restore it" (https://developers.openai.com/codex/app/worktrees, docs, fetched 2026-12-07).
- **Scheduled tasks.** "The **Scheduled** view acts as your inbox. Scheduled task runs with findings appear there, and an unread indicator shows when a run needs your attention." Also: "frequent schedules can create many worktrees over time. Archive scheduled runs you no longer need" (https://developers.openai.com/codex/app/automations).
- **Cloud.** "Inspect changed files and check results, request follow-up changes, and commit or open a pull request when you're ready" (https://developers.openai.com/codex/cloud). Until the person does, the work sits in the task.

### 1.3 Cursor (docs now "Grok Build")

- Agents Window worktrees: "After the agent finishes, review the result in the Agents Window. You can keep working in the worktree, create a commit or PR from that checkout, or bring the result back into your main workspace." Cleanup keeps "the newest worktrees up to the configured machine-wide maximum" (default 25), and "Cleanup does not read git status, so a worktree holding uncommitted changes, untracked files, or commits you have not pushed is removed like any other once it falls outside the cap." Worktrees "created outside the manager (for example, worktrees created by `/worktree` skills or `git worktree add`) are eligible for deletion" (https://cursor.com/docs/configuration/worktrees, docs, fetched 2026-12-07).
- Earlier defaults from staff (2025-12-14): "By default it keeps up to 20 worktrees per workspace and cleans every 6 hours" (https://forum.cursor.com/t/146189).
- Cloud agents "work on a separate branch, then push changes to your repo for handoff" and "produce merge-ready PRs" (https://cursor.com/docs/cloud-agent).

### 1.4 GitHub Copilot cloud agent

- "a new `copilot/` branch is created for Copilot"; "Draft pull requests created by Copilot cloud agent must be reviewed and merged by a human. Copilot cloud agent cannot mark its pull requests as 'Ready for review' and cannot approve or merge a pull request" (https://docs.github.com/en/copilot/concepts/security-governance-and-network-settings/risks-and-mitigations, docs, fetched 2026-12-07). Every task's work is therefore an open PR, visible in GitHub's normal lists.
- "Stopping a session ends the GitHub Actions run and preserves any commits already pushed." Cloud sessions "can be archived but not deleted" (https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/track-copilot-sessions).
- Agent Merge: "Copilot watches a pull request and works on the blockers you select: failed GitHub Actions workflows, merge conflicts, or both" (https://docs.github.com/en/copilot/concepts/agents/coding-agent/about-coding-agent).

### 1.5 Devin

- Session states in the v1 API: `working`, `blocked`, `expired`, `finished` and suspend states; each session carries its `pull_request` (https://docs.devin.ai/api-reference/v1/sessions/retrieve-details-about-an-existing-session). In v3: `working`, `waiting_for_user` ("needs user input"), `waiting_for_approval`, `finished` (https://docs.devin.ai/api-reference/v3/sessions/get-enterprise-session).
- A coordinator session can "Get notified when a child finishes or needs input" (https://docs.devin.ai/work-with-devin/advanced-capabilities).
- I found no Devin view of unmerged work across sessions; absence not verified.

### 1.6 Aider

- "Whenever aider edits a file, it commits those changes with a descriptive commit message." Before editing dirty files, "Aider will first commit any preexisting changes"; `/undo` discards the last change (https://github.com/Aider-AI/aider/blob/main/aider/website/docs/git.md). Nothing is left uncommitted by default, but commits land on the current branch and nothing tracks whether they're pushed or merged.

### 1.7 Cline, Gemini CLI

- Cline's Focus Chain todo list (introduced v3.25.0, 2025-08-15) is deprecated: "In our testing, we found that it was no longer providing enough additional benefit on top of the current harness to maintain it as a separate feature" (https://docs.cline.bot/resources/deprecations). By v4.1.23 (2026-10-07) the changelog fixes "leftover Focus Chain checklist rows".
- Cline's question tool is `ask_question` (https://docs.cline.bot/tools-reference/all-cline-tools).
- Cline Kanban (research preview): "each card gets an isolated git worktree"; "Ship changes via Commit or Open PR"; "Clean up by moving cards to trash (worktrees are removed)" (https://docs.cline.bot/usage/kanban). Commit "merges the worktree changes into a commit on your base branch"; the agent "intelligently handles merge conflicts if the base branch has moved"; a trashed card keeps a "resume ID" (https://docs.cline.bot/kanban/core-workflow).
- Gemini CLI `write_todos`: statuses include `cancelled` and `blocked`; "Todo state is scoped to the current session" (https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/todos.md).

### 1.8 Parallel-agent managers and agent trackers

- **Conductor** (Mac app running Claude Code, Codex or Cursor per workspace and branch). The Checks tab "collects the state you need before merging a workspace": git status, PR metadata, CI, deployments, review threads, todos. "Conductor may block or discourage merge actions when required work is still open, such as unresolved todos or failed checks." Settings choose "whether to delete branches on archive, and whether to archive workspaces after their pull request merges". Archived workspaces restore from the History pane with chat history (https://www.conductor.build/llms-full.txt, docs, fetched 2026-12-07).
- **Beads** (git-backed issue tracker for agents): "It replaces messy markdown plans with a dependency-aware graph, allowing agents to handle long-horizon tasks without losing context" (README). Dependency types include `discovered-from` (docs/cli-reference/dep.md). `bd defer` is a snooze: "A defer WITH a date is a snooze ... A defer WITHOUT a date is the indefinite icebox"; deferred issues "don't show in 'bd ready' but remain visible in 'bd list'" (docs/cli-reference/defer.md). Its own AGENTS.md, "Ending a session": "Record follow-up work as GitHub issues" and "Report changed files, validation run, and anything left open" (https://github.com/steveyegge/beads, AGENTS.md last committed 2026-11-13). Thoughtworks' Radar placed Beads in "Trial" (November 2026; seen in search results only).

### 1.9 Summary

| Harness | Open questions after the session | Unmerged work surfaced | Its worktrees and branches |
|---|---|---|---|
| Claude Code | AskUserQuestion waits in the session; Desktop yellow dot per session | Agent view: background sessions' PRs ("Ready for review"); exit prompt for its worktrees; cloud Stop hook blocks unpushed | Clean ones removed; dirty ones prompt or wait for a sweep; `-p` leaves them |
| Codex | Async questions close at turn end by design | Cloud tasks wait for "commit or open a pull request"; Scheduled inbox with unread marker | Keep 15; delete on archive with a snapshot to restore |
| Cursor / Grok Build | None found | Agents Window review; cloud agents open PRs | Cap 25 per machine; cleanup ignores git status |
| Copilot cloud agent | Session log | Always a draft PR on `copilot/` a human must merge | Branch stays; sessions archived, not deleted |
| Devin | `blocked` / `waiting_for_user` state | PR per session | Not documented |
| Aider | None | Commits every edit; push and merge untracked | No branches by default |
| Cline | `ask_question` in the task | Kanban card until Commit or PR | Trash removes the worktree |
| Conductor | Todos in Checks | Checks tab; may block merge on open todos | Optional auto-archive after merge; restorable |

Across all of them, nothing keeps one list of open questions and unmerged work across sessions, devices and harnesses with an explicit finish-or-drop for each. The closest pieces: Claude Code's agent view (its own background sessions only), Conductor's per-workspace Checks, Codex's snapshot-before-delete, and Copilot's "always a PR".

**A trend.** Agent-written checklists are going away: Claude Code dropped its task tools on newer models (2026-08-14), Cline deprecated Focus Chain, and Codex's `update_plan` reportedly became opt-in. A design can't rely on the agent's own todo list to know what's open.

---

## 2. User feedback

### 2.1 How common

Issue titles in each tracker, searched 2026-12-07 (a rough proxy: titles only, overlapping, some unrelated):

| Title contains | anthropics/claude-code | openai/codex |
|---|---|---|
| worktree | 1,350 | 358 |
| worktree + cleanup | 53 | 16 |
| worktree + stale | 50 | 7 |
| worktree + never | 55 | 3 |
| archive + worktree | 19 | 21 |
| uncommitted | 70 | 22 |
| unpushed | 15 | 1 |
| unanswered | 31 | 9 |
| question card | 7 | 9 |

Most common are worktree pile-ups and cleanup that loses work, then questions that vanish. "Done" with work left unmerged appears less often as a title, but runs through many reports below. Of the reports read, the most-reacted are #102273 (58 reactions, the end-of-turn question box), #26725 (34, stale worktrees) and Codex #43803 (16, vanishing async questions).

### 2.2 Worktrees and branches pile up

- "Claude Code creates git worktrees ... but has no mechanism to clean them up if a session ends without proper cleanup ... each session is completely unaware of what previous sessions left behind." Branches "cannot be deleted even with `git branch -D`" while checked out in a dead worktree, and "The only way a user discovers these is by stumbling into the `cannot delete branch` error" (https://github.com/anthropics/claude-code/issues/26725, 2026-02-18, open, 34 reactions, 17 comments). Scale in its comments: "15 orphaned agent worktrees from a single session" (2026-02-26); "13 abandoned worktrees holding 13.8 GB ... accumulated over about 11 days" (2026-08-13); "On 2026-05-26 we cleaned up 113 of 114 worktrees under `.claude/worktrees/`" (2026-09-05); "287 worktrees across 101 repos, about 54 GB" (2026-11-17).
- Agents bypass the harness's worktree tool. Across one user's logs from about 55 repos: `EnterWorktree` called "exactly once, ever", against "27 separate raw `git worktree add` invocations via Bash"; in one repo "43 of 51 sessions (84%)" ran in worktrees made by raw git, and "That repo alone accumulated 25+ stale `claude/*` branches" (https://github.com/anthropics/claude-code/issues/80132, 2026-07-22). Cursor staff on a /tmp wipe: "The /tmp/wt-… folders most likely came from the agent running git worktree add itself" (https://forum.cursor.com/t/176038, 2026-10-24).
- Codex: "creates a full checkout per task under `~/.codex/worktrees/<name>/<repo>` and never reclaims it"; "There is no `codex worktrees` (or equivalent) command to list them, show which branch each holds, or remove the ones that are finished" (https://github.com/openai/codex/issues/54891, 2026-10-17). On HN: "Codex ended up creating thousands of artifacts, basically loads of screenshots, in its worktrees, and doesn't clean up after itself" (https://news.ycombinator.com/item?id=50135035, 2026-10-17).
- Cursor: "two worktrees were created in a 20-minute session totaling 9.82 GB" (https://forum.cursor.com/t/146189, 2025-12-13); "There are dozens of worktrees under .cursor/worktrees/mono/" (https://forum.cursor.com/t/151964, 2026-02-15).
- "Desktop app: archiving a session leaves its local branch behind" (https://github.com/anthropics/claude-code/issues/102546, 2026-10-15).

### 2.3 Cleanup that destroys work

- Claude Code exit cleanup "printed `Cleaning up worktree (no pending changes)…` and silently removed a worktree **holding 5 unpushed commits**", after a compaction left its state stale (https://github.com/anthropics/claude-code/issues/79899, 2026-07-21).
- Desktop GC ran `git worktree remove --force` on an idle worktree and deleted git-ignored SQLite databases, JSONL outputs and about 2.9 GB of generated images ("days of paid model output"); it looked clean because `git status` doesn't report ignored files (https://github.com/anthropics/claude-code/issues/98186, 2026-09-29). Also "Worktree cleanup silently removes worktrees whose submodule clones hold stashes or unpushed commits" (https://github.com/anthropics/claude-code/issues/107997, 2026-11-06).
- Background agents killed by sleep: "any uncommitted work in their isolated worktrees is permanently lost", with no notification (https://github.com/anthropics/claude-code/issues/63023, 2026-05-28, 6 reactions, 10 comments).
- Codex: archiving a chat removed a worktree another chat used; "I would expect it to ASK me if I want the worktree removed- not to remove a worktree that cost me 10% of my limits to create with no way to restore it" (https://github.com/openai/codex/issues/48196, 2026-09-25).
- Cursor: cleanup "runs git branch --contains <commit> and then force-deletes all matching branches", including the user's own source branch; staff: "That's a clear bug"; a reply: "This is very very bad. I lost alot due to this" (https://forum.cursor.com/t/146865, 2025-12-19). Archive "can remove a local worktree even when it contains substantial uncommitted changes ... The conversation itself can be unarchived, but the deleted worktree and its uncommitted state are not restored with it" (https://forum.cursor.com/t/167129, 2026-07-31). "I lost about 16 hours of work in one wipe" (/tmp worktrees, https://forum.cursor.com/t/176038, 2026-10-24).
- Users ask for a preview before archiving: Claude Desktop should warn when a worktree holds "uncommitted changes", "untracked files" or unmerged work; the reporter found two untracked files that merged docs linked to only "because I asked Claude to check every worktree by hand" (https://github.com/anthropics/claude-code/issues/103010, 2026-10-17). Codex: "expose archive-impact preview" enumerating "the complete affected scope before an agent invokes archival" (https://github.com/openai/codex/issues/57803, 2026-10-28).

### 2.4 Questions that vanish

- Codex: an async question card "is **automatically dismissed**" when the final message renders; "The final message then references the now-invisible question ... leaving the user with no way to review the question content or answer it" (https://github.com/openai/codex/issues/43803, 2026-09-08, 16 reactions, 23 comments). Same on Windows (https://github.com/openai/codex/issues/48563, 2026-09-26, 10 comments), plus #55937, #43057, #59877, #45646 and #65846 (2026-12-05).
- Claude Desktop: "The unanswered question disappears without a trace ... decisions Claude was waiting for sat unanswered for hours because each new notification-driven turn replaced the box" (https://github.com/anthropics/claude-code/issues/105146, 2026-10-26). "a message sent while AskUserQuestion is open discards all questions and tells the model 'do not re-ask'" (https://github.com/anthropics/claude-code/issues/112234, 2026-11-25). Resume labels a question left open when the process ended as "User declined to answer questions" (https://github.com/anthropics/claude-code/issues/97709, 2026-09-27).
- Requests for exactly this feature: an "Open-questions sidebar". In prose, "The questions scroll away under tool output. Numbering restarts in every reply, ... and nobody keeps track of which ones are still open"; with AskUserQuestion, "once answered the question is gone from view" (https://github.com/anthropics/claude-code/issues/111205, 2026-11-19). "There's no single place where I can see: how many questions are still open, and in which thread", with a hand-made dashboard as the workaround (https://github.com/anthropics/claude-code/issues/111944, 2026-11-24). Also #112729 (2026-11-27, "A persistent, color-coded status area beside the prompt: what needs a response, what runs (ETA), what is done or failed"), #105778 (2026-10-28) and #113977 (2026-12-04).
- Silence treated as consent: "treats an unanswered A/B choice as approval" (https://github.com/anthropics/claude-code/issues/66792, 2026-06-10); "Projects coordinator runs paid subagents without approval (unanswered card treated as 'Yes')" (https://github.com/anthropics/claude-code/issues/112983, 2026-11-29).

### 2.5 The person's own questions dropped

- "After compaction, the summary said a user message had been answered, but no reply was ever written." The agent "wrote 'answered' into a working-notes file" without replying; the answer came "2 h 21 min after the question" (https://github.com/anthropics/claude-code/issues/98945, 2026-10-02).
- Messages sent mid-turn get "Visually buried" and are "Often effectively unanswered" (https://github.com/anthropics/claude-code/issues/78377, 2026-07-17). Auto-compaction mid-answer leaves "the original question unanswered"; the reporter asks to "flag it as unresolved" and "re-ask any unanswered questions" (https://github.com/anthropics/claude-code/issues/32914, 2026-03-10).
- HN: "the failure I hit most is not that the agent forgets, it is that it re-opens things the team already closed" (https://news.ycombinator.com/item?id=48716535, 2026-06-29).

### 2.6 "Done" with work uncommitted, unpushed or stranded

- Spawned Desktop tasks "can **end with that work uncommitted**" with no notification: "The outcome is correct, finished work that exists only as an on-disk diff, with zero signal that it exists" (https://github.com/anthropics/claude-code/issues/77661, 2026-07-15).
- Scheduled Routines "land work on a random harness-assigned session branch, overriding the agent's own `git checkout -B`, so work is silently stranded and never merged" (title of https://github.com/anthropics/claude-code/issues/69783, 2026-06-20).
- `--cloud`: "About 2.5 h of cloud runtime produced nothing retrievable"; one run "finished and committed the work, but couldn't push it" (https://github.com/anthropics/claude-code/issues/100853, 2026-10-09). Codex Web: "Codex made 2 commits. They are not reflected in the UI nor in github branch" (https://github.com/openai/codex/issues/21771, 2026-05-08).
- Steps after "completion" get skipped. Claude, asked at the end of a 12-hour session: "Stop asking me to remember. Any fix whose enforcement is 'the assistant will do X' has failed repeatedly and will keep failing. If it isn't executed by code, assume it won't happen consistently" (https://github.com/anthropics/claude-code/issues/92012, 2026-09-04).

### 2.7 Follow-ups lost at merge or archive

- A month-long coordinator session (Opus 5.5): "When the coordinator merged the 1st PR, the app auto-archived that session, and the coordinator handed the 2nd PR to no one. I only found out three days later, when I asked, that nobody was working on it." The ask: "keep to-dos and handoff items through context compaction, and when a PR merges and its session is auto-archived, flag follow-up work that has not been handed off" (https://github.com/anthropics/claude-code/issues/109798, 2026-11-14).
- "Many users treat a session as 'done' once its main change is merged, and archive is the obvious cleanup step" (#103010, above).

### 2.8 Indicators that became noise, and end-of-turn boxes

- Claude Desktop's yellow dot "does NOT clear when I click into and read the message"; "permanent visual noise ... makes the unread-tracking useless because I can't trust the dots anymore" (https://github.com/anthropics/claude-code/issues/64193, 2026-05-31). From about 2026-10-20 it appeared "whenever Claude sent the last message, even when the conversation is simply over"; "it no longer carries any signal and I've started ignoring it, which defeats its purpose" (https://github.com/anthropics/claude-code/issues/104089, 2026-10-21).
- Parked questions: "I often leave a question open in the Code tab because I want to come back to it later. The yellow dot makes those threads look like they need my attention, and clearing each one with 'Mark as completed' is tedious" (https://github.com/anthropics/claude-code/issues/114479, 2026-12-06).
- Desktop header "shows 'Commit changes' button + diff counter on a clean working tree" (https://github.com/anthropics/claude-code/issues/65377, 2026-06-04, 11 reactions). VS Code's Source Control badge counted "hidden repositories (e.g., worktrees created by background agent sessions)" (https://github.com/microsoft/vscode/issues/300795, 2026-03-11).
- The end-of-turn next-step box (58 reactions, 24 comments): "Squeezing them into 1-2 buttons frames the choice too narrowly"; "The context and reasoning sit inside the button's hidden message, so I can't see what I'm agreeing to until I click"; "It pushes toward clicking the suggested answer instead of discussing it" (https://github.com/anthropics/claude-code/issues/102273, 2026-10-15). In comments: "a box with a question ends the turn. The box replaces the answer instead of following it" (2026-10-16); the box "duplicates a question the model has already asked in the message" (2026-10-19); "A button shows about three words ... but clicking it sends a longer message the user never sees first" (2026-10-23). Workarounds tell the model to avoid the box.

### 2.9 End-of-run git checks that misfire (Claude Code cloud Stop hook)

- False negative: where `origin/HEAD` is unset, a failing `rev-list` becomes "nothing unpushed", so "a branch created with `git checkout -b …` that has real, never-pushed commits produces no warning at all." False positive after a merged PR: "The hook then demands a push for a commit that is already on `origin/main`. Observed four times in one session, each answered by a push that changed nothing" (https://github.com/anthropics/claude-code/issues/95524, 2026-09-19).
- It reads local remote-tracking refs, so in single-branch clones "A fully pushed branch is reported as unpushed", and "The same logic can pass unpushed work, silently" (https://github.com/anthropics/claude-code/issues/111093, 2026-11-19; also #96137, 2026-09-22).
- It flagged GitHub's own merge commit and told the agent to amend it, which "rewrites already-published `master` history" (https://github.com/anthropics/claude-code/issues/83490, 2026-08-03).
- It compares only with the session branch, so pushing to an authorized `main` never satisfies it, and obeying it creates "a claude/<name> branch in my repository that I never wanted" (https://github.com/anthropics/claude-code/issues/103232, 2026-10-18).

### 2.10 Community discussion (Hacker News, blogs)

- Review is the bottleneck: "the natural bottleneck on all of this is how fast I can review the results" (Simon Willison, https://simonwillison.net/2025/Oct/5/parallel-coding-agents/, 2025-10-05). On HN: "How are people productive using 10 parallel agents? Doesn't human review time become a bottleneck?" (https://news.ycombinator.com/item?id=46424471, 2025-12-29, on the Superset Show HN with 96 points).
- Many "Show HN" tools exist just to manage parallel agents and their worktrees (Superset 2025-12-23, Optio 2026-03-25 with 88 points, Dmux, Git-lanes, wt, Craig and others per the Algolia search). Demand for an overview of parallel work is visible; none found claims to track questions and unmerged work together.
- Reddit could not be searched (see the top).

---

## 3. Adjacent tools worth copying

### 3.1 Git primitives, and what they miss

- **`git cherry`** compares patch IDs: "The equivalence test is based on the diff ... git-cherry therefore detects when commits have been 'copied' by means of git-cherry-pick(1), git-am(1) or git-rebase(1)" (git-cherry(1), git 2.56.1). It doesn't claim squash merges.
- **Tested 2026-12-07** in a throwaway repo (git 2.56.1): a two-commit branch squash-merged into main showed `+ +` in `git cherry main feat2` (not merged); a one-commit branch squash-merged showed `-` (merged); a rebased and fast-forwarded branch was reachable. `git branch --no-merged main` listed both squash-merged branches. The git-delete-squashed method (below) showed `-` for the two-commit squash.
- **git-delete-squashed**: "creates a temporary dangling squashed commit with `git commit-tree`. Then it uses `git cherry` to check if the squashed commit has already been applied" (https://github.com/not-an-aardvark/git-delete-squashed). It fails when the squash merge resolved conflicts or was edited, since the diff then differs.
- **gh-poi** uses the PR's state: "Its GitHub integration considers each PR's state and the commits associated with a local branch, allowing it to clean up squash-merged PRs safely." Its table: squash-merged with a PR ✅; "Squash-merged locally, without an associated GitHub PR" ❌ for both gh-poi and `git branch --delete-merged`; "PR closed without merging" handled with `--state closed` (https://github.com/seachicken/gh-poi, 1,038 stars, pushed 2026-11-14).
- **git-trim**: "`git branch --merged`'ll likely to betray you when branches are rebase merged or squash merged" (https://github.com/foriequal0/git-trim).
- **`git branch --delete-merged`** (new in git 2.56.0, tagged 2026-09-28): deletes local branches whose tip is reachable from their configured upstream; skips a branch whose upstream ref no longer exists or is checked out in any worktree, and honors `branch.<name>.deleteMerged=false`; "A branch whose work has not yet been merged into its upstream is silently skipped" (git-branch(1)). Reachability only, no squash detection.
- **`git bundle`** keeps refs only: "you will only include refs and commits reachable from those refs. You will not include other local state, such as the contents of the index, working tree, the stash, per-repository configuration, hooks, etc." (git-bundle(1)).
- **`git for-each-ref`** `%(upstream:track)` "prints '[gone]' whenever unknown upstream ref is encountered" (git-for-each-ref(1)), the usual sign that a PR's branch was deleted after merge. **`git worktree list --porcelain`** annotates "locked" and "prunable" (git-worktree(1)), and lists worktrees wherever they live, including /tmp.

### 3.2 Forge views and settings

- GitHub's branch views: "Yours", "Active" ("committed to within the last three months") and "Stale" ("no one has committed to in the last three months, ordered by the branches with the oldest commits first") (https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-branches-in-your-repository/viewing-branches-in-your-repository).
- "You can have head branches automatically deleted after pull requests are merged" (https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/configuring-pull-request-merges/managing-the-automatic-deletion-of-branches). Local copies then show `[gone]`.
- `gh status` lists assigned issues and PRs, review requests and mentions across subscribed repos; `gh pr status` shows "relevant pull requests" with checks and reviews (gh 2.x help). gh-dash: "User-defined, per-repo, PRs & issues sections" in a keyboard-driven terminal UI (https://github.com/dlvhdr/gh-dash, 12,806 stars).
- Graphite's PR inbox has six default sections: "Needs your review", "Approved", "Returned to you", "Merging and recently merged", "Drafts", "Waiting for review" (https://graphite.com/docs/use-pr-inbox). They're grouped by whose move it is, and recently merged items stay in view.

### 3.3 Always-visible indicators

- Starship's `git_status` prompt module shows ahead `⇡`, behind `⇣`, stashed `$`, modified `!`, untracked `?` for the current directory; `up_to_date` defaults to `''`, so a clean repo shows nothing. Defaults `scan_timeout` 30 ms and `command_timeout` 500 ms; "The Git Status module is very slow in Windows directories ... in a WSL environment" (https://github.com/starship/starship/blob/master/docs/config/README.md). An always-on indicator must be cheap: cached, not a live scan per render.
- VS Code's Source Control count badge broke when agent worktrees were counted (#300795 in §2.8).
- Sapling's smartlog is the default view: "Your not-yet-pushed commits" and "Which commits are old and have been landed, rebased, amended, etc. See the 'x' commit, with the 'Landed as YYY' message". It "provides you with a succinct view of your work by hiding all commits that aren't relevant to you" (https://github.com/facebook/sapling/blob/main/website/docs/overview/smartlog.md). Landing is shown with its evidence, and landed work then drops out.
- jj's default `jj log` is `present(@) | ancestors(immutable_heads().., 2) | trunk()` (https://github.com/jj-vcs/jj/blob/main/docs/config.md): your mutable, unmerged work by default.
- multi-git-status scans folders (default depth 2) for "Uncommitted changes", "Untracked files", "Needs push", "Needs upstream ... Changes in the branch may otherwise never be pushed or merged", and stashes. It "does NOT contact the remote by default" and "makes no guarantees that *all* states are taken into account" (https://github.com/fboender/multi-git-status). gita is a similar multi-repo tool (https://github.com/nosarthur/gita, 1,975 stars).

### 3.4 Reminders and stale bots

- GitHub scheduled reminders for teams go to Slack, for up to five repositories, with filters to cut noise: "Ignore drafts", "Require review requests", "Ignore approved pull requests", "Minimum age", "Minimum staleness", "Ignored terms", "Ignored labels" (https://docs.github.com/en/organizations/organizing-members-into-teams/managing-scheduled-reminders-for-your-team).
- Stale bot, which follows up on and closes inactive PRs, studied across 20 large projects: it helped clear backlogs and sped reviews, "However, Stale bot can also negatively affect the contributors as the projects experienced a considerable decrease in their number of active contributors after the adoption. Therefore, relying solely on Stale bot to deal with inactive PRs may lead to decreased community engagement and an increased probability of contributor abandonment" (Khatoonabadi et al., https://arxiv.org/abs/2305.18150, submitted 2023-05-29; abstract read, not the full paper).

### 3.5 What works and what becomes noise

Works:
- Evidence-based state shown in place: Sapling's "Landed as", Claude agent view's purple merged label, `[gone]` upstreams, gh-poi's PR-state check.
- Grouping by whose move it is (Graphite; Claude agent view's "Needs input" and "Ready for review" first).
- Snapshot before delete with restore (Codex).
- Refusing to delete unpushed work (`claude rm`).
- A pre-merge checklist that includes open todos (Conductor).
- Clean showing as nothing or almost nothing (Starship).

Becomes noise:
- Markers that don't clear or that fire on non-events (yellow dot, #64193 and #104089).
- Counts that include things the person didn't make or can't act on (VS Code's badge with agent worktrees; a diff counter on a clean tree).
- End-of-turn boxes that replace the report or hide what a button sends (#102273).
- Time-based auto-closing (Stale bot study).
- Reminders without filters (GitHub's reminder options exist for that reason).
- Checks that use stale local refs and loop on false positives (the cloud Stop hook).

---

## 4. What this means for the design

References are to the entry's proposed decisions and questions (D-THR-n, Q-THR-n). "Supports" means the evidence backs the proposal as written. "Change" means it argues for changing the text.

**R-THR-1 to R-THR-7, as a whole.** Supported. No harness surveyed keeps one cross-session list of open questions and unmerged work with an explicit finish or drop (§1.9). Users ask for the pieces by name: an open-questions sidebar (#111205), one overview banner across threads (#111944), a warning before archiving unmerged work (#103010), an archive-impact preview (#57803), a follow-up flag when a PR merges (#109798). The owner's habit of asking for all open questions and unmerged work matches #103010: "I only found them because I asked Claude to check every worktree by hand."

**D-THR-2 (where questions come from).**
- Supports filing ask_person questions left at run end. Non-blocking questions are exactly the ones that vanish: Codex's async cards close at turn end by design (#51809), and Claude Desktop's box is replaced by later turns (#105146). Entry 1's §34.7 makes ask_person non-blocking, so this filing is what keeps it safe.
- Supports the person's own questions as `asks`: compaction marked an unanswered message "Answered" (#98945), mid-turn questions get buried (#78377), auto-compaction drops the reply (#32914).
- Qualification: an agent's own "answered" note isn't evidence. In #98945 the agent wrote "answered" in its notes without replying. Close an ask only when the result's text actually answers it: the reviewer's check (Q-THR-10), not the agent's claim (§31.7's rule that the agent's own "done" never counts).

**D-THR-3 (where work comes from). Change, three points.**
1. *Squash merges.* The text "Branches are checked with patch-equivalence (`git cherry`), so squash and rebase merges count as merged" is only half right. `git cherry` catches rebase and cherry-pick merges, and squashes of a single commit, but not squash merges of several commits (git-cherry(1); tested above). Proposed evidence order:
   - (a) reachable from the default branch;
   - (b) a merged PR whose head is the branch or its tip, from the forge (gh-poi's method);
   - (c) per-commit patch-id (`git cherry`) for rebase merges;
   - (d) the squashed-diff patch-id (git-delete-squashed's `commit-tree` method) for squash merges without a PR;
   - (e) otherwise it stays open.

   A squash whose conflicts were resolved by hand matches none of these, so the person closes it in one step. A deleted remote branch (`[gone]`), or Claude Code's "remote branch is deleted and its non-merge commits are already on the default branch", is a hint shown to the person, not proof.
2. *Scan git, not the harness's records.* Agents create most worktrees with raw `git worktree add` (27:1 in #80132), and sometimes in /tmp (Cursor #176038). Use `git worktree list --porcelain` in every repo the run touched, which finds worktrees wherever they are. Flag worktrees under temp folders as at risk. This also gives D-THR-15 its "declared vs found" numbers.
3. *Freshness.* Decide "unpushed" against the remote, not possibly stale local remote-tracking refs. The cloud Stop hook's false negatives and positives came from exactly that (#95524, #111093, #96137). Treat a branch with no upstream as unpushed (multi-git-status's "Needs upstream"). Count a commit as pushed if any remote ref contains it, not only the session's branch (#103232). That means a fetch or `ls-remote` to the person's own remote, which fits D-THR-14 since no URnetwork service is in the path.

**D-THR-5 (auto-close on evidence).**
- Supports evidence-only closing. The Stale bot study shows time-based closing costs contributors, and Sapling's "Landed as" is a working model of closing with evidence in view.
- Two additions:
  - (i) Closing one thread on merge must never close the run's other threads. #109798's follow-up PR was lost when a merge auto-archived its session, and Conductor offers exactly that auto-archive. The later list and planned follow-ups stay open.
  - (ii) Show recently closed threads with their evidence in the review for a while ("Merging and recently merged" in Graphite, "Landed as" in Sapling), so an automatic close is seen, not silent (R-THR-3).

**D-THR-6 (the indicator) and Q-THR-6, Q-THR-7.**
- Supports two indicators (Q-THR-7). Claude Code itself shows only a waiting count (`← 2 agents`), and its users complained when "needs input" fired on finished sessions (#104089).
- The lesson is precision over recall:
  - count only threads the record still holds open on evidence;
  - count each once;
  - recompute from cached scan results, not a live scan per render (Starship's timeouts).

  One false count teaches people to ignore it (#64193, #104089, #65377, VS Code #300795).
- Q-THR-6 (show "Nothing left behind" at zero): the owner's "at all times" settles it. Prompts like Starship show nothing when clean, so keep the zero state quiet, as proposed.

**D-THR-7 (the review).**
- Supports keys and grouping by folder or repo.
- Suggests ordering within a repo by whose move it is: waiting on you now (questions, PRs ready to merge), then waiting on others (PR in review or CI), then the rest. Graphite and Claude's agent view both do this, and Q-THR-7's answer already puts "what's waiting now first".
- A PR waiting for someone else's review is unmerged work the person can't finish. Mark it "waiting" and leave it out of the amber aging (D-THR-12). *Possible owner question.*

**D-THR-8 (Finish).**
- Supports Finish doing the work, and the defaults in Q-THR-11:
  - Cline Kanban's Commit or Open PR with the agent resolving conflicts;
  - Copilot's Agent Merge for CI failures and conflicts;
  - Claude background sessions' rule of draft PR, never merge or push to main unasked;
  - Conductor holding merge while todos or checks are open, which matches "check" coming first in D-THR-8.
- "Use the recommended answer" must show the full text it will send before sending it. #102273's complaint is that "A button shows about three words ... but clicking it sends a longer message the user never sees first."
- Silence must never count as an answer: #66792 and #112983 treated unanswered cards as "Yes".

**D-THR-9 (Drop) and Q-THR-4. Change.**
- A git bundle holds refs and commits only, not the index, working tree or stash (git-bundle(1)). So "archives it as a git bundle" would lose exactly what's most often at risk: uncommitted edits, untracked files and stashes. Before removing anything, Drop should:
  - commit the working tree, including untracked files, to an archive ref (with a temporary index, leaving the branch alone);
  - turn each stash entry into an archive ref;
  - bundle those refs with the branch;
  - list gitignored files that removal would delete, with sizes, since cleanup that ignored them destroyed "days of paid model output" (#98186) and Claude's docs warn "you can lose them at exit".
- Never `git worktree remove --force` without the archive.
- Never delete branches by `--contains` matching (Cursor #146865); only the branch the thread names.
- Codex's snapshot-before-delete with restore (§1.2) and `claude rm`'s refusal for unpushed commits support the 30-day restorable archive.
- Drop on a question: "the agent's stated default stands" is fine as the person's explicit act, but the default can't authorize an outward or paid action without the usual approval (#112983).

**D-THR-10 (end-of-run check) and Q-THR-5.**
- Supports a gate the Harness runs rather than a prompt rule:
  - Claude's own account (#92012: "If it isn't executed by code, assume it won't happen consistently");
  - Codex's prompt rule "Finish with all items completed or explicitly canceled/deferred before ending the turn" is unenforced;
  - this matches entry 3's finding (§35.4) that "a limit stated only in the prompt doesn't hold".
- Three cautions from the one shipped gate, Claude's cloud Stop hook:
  - (i) the gate files threads and never instructs git actions; the hook told agents to push needlessly, create unwanted branches and amend published history (#95524, #103232, #83490);
  - (ii) it can't loop: if filing fails or the check can't decide, file the thread as "unverified" and let the run end;
  - (iii) its git facts must be fresh (D-THR-3 point 3).
- The "Left open" line must follow the full result, never replace it, and must not repeat a question already in the reply (#102273's "The box replaces the answer instead of following it").

**D-THR-11 (starting in a folder with open threads).**
- Supports one line plus context for the agent. #26725: "each session is completely unaware of what previous sessions left behind." Claude Code's Session recap and SessionStart `additionalContext` are precedents.
- Addition: also give the agent the folder's recently dropped threads, marked dropped, so it doesn't offer them again (HN: agents "re-open things the team already closed").

**D-THR-12 (reminders) and Q-THR-8.**
- Supports no notifications by default. GitHub's reminders needed many noise filters, and the Stale bot study shows automatic follow-up has a social cost.
- If the weekly digest is on, it should skip threads newer than a minimum age and threads waiting on others, as GitHub's "Minimum age" and "Ignore drafts" do.

**Q-THR-2 (only Finish and Drop, no snooze).**
- The owner's rule stands, but evidence cuts the other way on one point. People do park items on purpose: #114479 "leave a question open ... because I want to come back to it later", and Beads ships `bd defer` with dated snoozes.
- What they object to is the attention signal on parked items, not their visibility. The proposal already avoids hiding. The amber at 7 days could still feel like the yellow dot on a deliberately parked thread.
- Option for the owner: a "keep open" mark that stops the amber and stays counted and listed. It doesn't hide anything, so it keeps the no-snooze rule. *Decider: owner.*

**Q-THR-1 (whose work).** Supports the Harness's runs, attached sessions and added folders, never the whole disk. Multi-repo scanners default to shallow depth (multi-git-status, depth 2). Cursor's cleanup shows that discovering worktrees outside the manager is necessary (it does) and dangerous when used to delete (it ignores git status).

**Q-THR-3 (one approval for Finish all after a preview).** Supported by the requests for previews before archive (#103010, #57803).

**Q-THR-9 (prose questions in lean mode).**
- Claude Desktop already detects unanswered questions for its yellow dot, and its false positives on "every session where Claude spoke last" made the marker meaningless (#104089). So the deterministic check should favor precision.
- The bench should measure false positives (threads the person drops as "not a question") as well as misses. Dropping a false one in one step, as proposed, is the right escape.

**D-THR-13 (programs).** Supported. Routines' work was "silently stranded and never merged" on harness-assigned branches (#69783), and Claude's `-p` runs skip worktree cleanup. Program runs leave the most leftovers with nobody watching. The end-of-run check should also confirm the branch the program meant to write exists and holds the work.

**D-THR-15 (the bench).** Add an indicator-precision measure: threads auto-filed that the person drops as false, per source. Keep "declared vs found", which #80132's 27:1 ratio suggests will be large for worktrees.

**Appendix K.** Nothing found argues that anything should wait on a thread.

**Entry 5 copy.** Nothing here bears on the /cli line. No competitor names belong in it, and no figures above are ours to claim.

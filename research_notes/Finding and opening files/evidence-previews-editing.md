# Evidence for question 4: previews, plain-text editors, and person–agent co-editing

Part A holds paper quotes checked against each PDF on 2026-12-07 (page numbers as in each factury note). Part B is the practice evidence (product announcements, official docs, source code, RFCs and authors' posts) fetched the same day; each quote there is tagged [exact] or [extract], vendor claims are marked, and it ends with conflicts and "could not confirm" lists.

# Part A: papers

## A Formal Investigation of Diff3 (Khanna, Kunal and Pierce, FSTTCS 2007) — note diff3-2007.md

Links: https://doi.org/10.1007/978-3-540-77050-3_40 ; read: https://www.cis.upenn.edu/~bcpierce/papers/diff3-short.pdf (PDF pages)

- "Despite abundant anecdotal evidence that people find diff3's behavior intuitive and predictable in practice, characterizing its good properties turns out to be rather delicate: a number of seemingly natural intuitions are incorrect in general." (p. 1)
- "require that the edited regions be separated by a large untouched region ... or require that the separating region be different from anything appearing anywhere else" ... "Most users of diff3 would probably guess (as we did) that either of these conditions is enough to guarantee a conflict-free synchronization. As the following example shows, this guess is wrong on both counts." (p. 7)
- "Call a τ-respecting configuration (A ← O → B) safe if the O2 component contains an element x that occurs exactly once in each of O, A, and B. Notice that there are no constraints on the length of O2: it may contain just x. 4.1.1 Theorem: Every safe τ-respecting configuration (A ← O → B) leads to a unique conflict-free synchronization." (p. 7)
- "if the structures being synchronized are replicas of a source code file, it is reasonable to expect that O2 will contain some completely unique line, such as a procedure header" (p. 7)
- "This well-separation condition is quite delicate, and we have found it difficult to generalize." (p. 9)
- "4.2.2 Fact: Diff3 is not idempotent." (p. 9); "re-running diff3 after a partially conflicting run can have unexpected consequences" (p. 4)
- "4.4.2 Fact: Diff3 is not stable, even for non-conflicting runs." (p. 11)
- "H is falsely conflicting if O[H] ≠ A[H] = B[H]" (p. 5)

## Collaborative Text Editing with Eg-walker (Gentle and Kleppmann, EuroSys 2025; arXiv 2409.14252v1) — note eg-walker-2409.14252.md

Links: https://doi.org/10.1145/3689031.3696076 ; read: https://arxiv.org/pdf/2409.14252v1 (CC BY 4.0)

- "merging their states using OT has a cost of at least O(n²), since each of one user's operations must be transformed with respect to all of the other user's operations." ... "In Section 4 we show a real-life example document that takes one hour to merge using OT." (p. 2)
- "While a document is being edited, we only hold the document text in memory, but no CRDT metadata. Most of the time, Eg-walker therefore uses 1–2 orders of magnitude less memory than the best CRDTs." (p. 2)
- "OT performance degrades dramatically on the asynchronous traces (6 seconds for A1, and 1 hour for A2)" (p. 12)
- "In these algorithms, the CRDT metadata needs to be in memory for the user to be able to edit the document" ... "OT and Eg-walker can load documents orders of magnitude faster than CRDTs by caching the final document state on disk, and loading just this data (essentially a plain text file)." (p. 12)
- "On the sequential traces Eg-walker outperforms our reference CRDT by a factor of 7–10×" (p. 12)
- "The red line at 16 ms indicates the time budget available to an application that wants to show the results of an operation by the next frame, assuming a display with a 60 Hz refresh rate." (p. 12, Figure 8)
- "Anecdotal evidence suggests that the majority of documents in practice are sequentially edited – that is, they either have a single author, or multiple authors who take turns to write." (p. 10)

## "When to Hand Off, When to Work Together" (Son et al., arXiv 2603.02050v5) — note concurrent-human-agent-2603.02050.md

Link: https://arxiv.org/abs/2603.02050 ; read: https://arxiv.org/pdf/2603.02050v5 (CC BY 4.0)

- "the first probe's inability to distinguish between user and agent actions on the canvas led to conflicts. Because the agent tracked overall canvas changes without separating user modifications, it sometimes reverted or misinterpreted concurrent user work. Participants who experienced this avoided intervening during execution, relegating their collaboration ideas to post-task interviews." (p. 5)
- "Participants engaged in concurrent interaction during 33.73% of turns" (p. 1); Table 1: Hands-off 69.41%, Observational 70.20%, Terminating 7.06% of turns (pp. 7 to 8)
- "Artifact takeover, in which users duplicate work-in-progress, could prompt the agent to preserve separate work areas so that the user can refine the copy while the agent continues the original." (p. 10)
- "Direct edits may contribute a local change or demonstrate a change the user wants applied to similar elements. Agents should consider this intended scope before carrying changes into subsequent operations." (p. 10)
- "Agents should structure execution as observable milestones that users can use as synchronization points" (p. 10, DI1)
- "In writing, these might be draft paragraphs or sections that users revise or copy into a separate version. In programming, they might be functions or tests that users refine while the agent works elsewhere." (p. 13)

## Abstract-only items (not checked against a PDF, not filed)

- InkSync, "Beyond the Chat: Executable and Verifiable Text-Editing with LLMs" (arXiv 2309.15337; UIST 2024), https://arxiv.org/abs/2309.15337. Abstract: "an editing interface that suggests executable edits directly within the document being edited" with Warn, Verify and Audit stages; "Two usability studies confirm the effectiveness of InkSync's components when compared to standard LLM-based chat interfaces".
- "Collaborative Document Editing with Multiple Users and AI Agents" (arXiv 2509.11826; CHI 2026), https://arxiv.org/abs/2509.11826. Abstract: N = 30, 14 teams, one week; "Agent profiles were viewed as personal territory, while created agents and outputs became shared resources."
- CoWriter (arXiv 2610.31277, October 2026), https://arxiv.org/abs/2610.31277. Abstract: "2.2× more successful agent engagements" than a standard LLM baseline.

# Part B: practice

# Q4 evidence: in-chat file previews, shared plain-text editors, and conflicts when a person and an agent edit one file

Retrieved 2026-12-07. Each bullet: claim or number — "quote" — URL.

How each quote was captured:
- **[exact]**: copied from raw source, raw markdown, JSON or page HTML fetched with curl and grep, or from a full-page dump. Whitespace was collapsed and markup macros were stripped; nothing else was changed.
- **[extract]**: quoted by the WebFetch summarizer, which limits quotes to about 125 characters and may introduce small slips. Treat these as near-verbatim and re-check before reprinting.
- **(vendor claim)**: a vendor's statement about its own product or benchmark.

---

## 1. ChatGPT Canvas (OpenAI)

**Primary source:** "Introducing canvas", OpenAI, October 3, 2024 (byline "OpenAI"; Research Lead: Karina Nguyen), https://openai.com/index/introducing-canvas/ **[extract]**

- **What it is.** — "We're introducing canvas, a new interface for working with ChatGPT on writing and coding projects that go beyond simple chat." — https://openai.com/index/introducing-canvas/
- **Shown beside the chat, in its own window.** — "Canvas opens in a separate window, allowing you and ChatGPT to collaborate on a project." — same URL
- **The model decides when to open it; the person can also ask.** — "Canvas opens automatically when ChatGPT detects a scenario in which it could be helpful." / "You can also include "use canvas" in your prompt to open canvas and use it to work on an existing project." — same URL
- **Rule for targeted edit versus full rewrite: the person's selection decides.** — "We trained the model to perform targeted edits when users explicitly select text through the interface". WebFetch reported the rest of the sentence only as a paraphrase: the model otherwise favours rewrites, and the behaviour is still evolving. — same URL
- **Same rule in OpenAI's release notes, 2024-10-03 entry.** — "The model knows when to open a canvas, make targeted edits, and fully rewrite." — https://help.openai.com/en/articles/9624314-model-release-notes **[extract]**
- **Core trained behaviours (paraphrase, not a quote).** Triggering canvas for writing and coding, generating diverse content types, making targeted edits, rewriting documents, and giving inline critique. — https://openai.com/index/introducing-canvas/
- **Version history.** — "You can also restore previous versions of your work by using the back button in canvas." — same URL
- **Writing shortcuts.** — "Suggest edits: ChatGPT offers inline suggestions and feedback." / "Adjust the length: Edits the document length to be shorter or longer." / "Change reading level: Adjusts the reading level, from Kindergarten to Graduate School." / "Add final polish: Checks for grammar, clarity, and consistency." / "Add emojis: Adds relevant emojis for emphasis and color." — same URL
- **Coding shortcuts.** — "Review code: ChatGPT provides inline suggestions to improve your code." / "Add logs: Inserts print statements to help you debug and understand your code." / "Add comments: Adds comments to the code to make it easier to understand." / "Fix bugs: Detects and rewrites problematic code to resolve errors." / "Port to a language: Translates your code into JavaScript, TypeScript, Python, Java, C++, or PHP." — same URL

**OpenAI's own evaluation numbers (all vendor claims, from internal evaluations):**
- **More than 20 automated internal evaluations.** — "We measured progress with over 20 automated internal evaluations." — same URL
- **83% (writing) and 94% (coding) for correctly triggering canvas,** against a zero-shot GPT-4o baseline given prompted instructions. — "reaching 83% and 94% respectively compared to a baseline zero-shot GPT‑4o with prompted instructions" — same URL
- **Coding was deliberately biased against opening canvas.** — "For coding, we intentionally biased the model against triggering to avoid disrupting our power users." — same URL
- **18% better than a prompted GPT-4o baseline.** WebFetch tied this figure to targeted edits; see "Could not confirm". — "GPT‑4o with canvas performs better than a baseline prompted GPT‑4o by 18%." — same URL
- **Inline comments: 30% more accurate and 16% higher quality** than zero-shot GPT-4o. The page summary says human evaluators judged comment quality. — "Our integrated canvas model outperforms the zero-shot GPT‑4o with prompted instructions by 30% in accuracy and 16% in quality." — same URL
- **Launch status.** — "Canvas is in early beta, and we plan to rapidly improve its capabilities." — same URL. Paraphrase of the launch availability: Plus and Team users first, Enterprise and Edu the following week, Free users after the beta.

**Later updates (model release notes) [extract]:**
- **2025-06-10.** — "Canvas is also currently not supported within o3-pro." — https://help.openai.com/en/articles/9624314-model-release-notes
- **2026-05-28: canvas removed from the current models.** — "With this update, canvas will no longer be available in GPT-5.5 Instant or GPT-5.5 Thinking." / "Paid users can continue using canvas for a limited time through legacy models until those models are sunset." — same URL

---

## 2. Claude artifacts, file creation, and the str_replace contract (Anthropic)

**Help centre:** "What are artifacts and how do I use them?". The page says "Updated this week" and shows no date. https://support.claude.com/en/articles/9487310-what-are-artifacts-and-how-do-i-use-them **[extract]**

- **When an artifact is made: criteria, including a size threshold of about 15 lines.** — "Claude creates an artifact when the content it's sharing meets these criteria:" / "It's significant and self-contained, typically over 15 lines." / "It's something you're likely to want to edit, iterate on, or reuse outside the conversation." / "It stands on its own without needing extra context from the conversation." / "It's content you're likely to refer back to or use later." — same URL
- **Placement.** — "An artifact opens in its own window beside your conversation." — same URL
- **Update by asking.** — "Ask Claude to change the artifact." — same URL
- **The person edits directly** (template-based artifacts). — "In an artifact made from a template, edit directly: type in a doc, edit a slide, or move elements on a design canvas." — same URL
- **Targeted edit anchored on the person's selection.** — "In a doc or Markdown document, highlight the text you want changed, click "Edit with Claude," and type your request." / "Claude makes the edit where you marked it, so you don't have to describe which section you mean." — same URL
- **Marked edit requests are queued and applied together**, with a per-file count shown. — "Each request is added to your next message, and the file list shows how many are waiting in each file." / "Send the message and Claude applies the whole batch in one pass." — same URL
- **Versions come from chat branches.** — "Edit an earlier message to create a different version of the chat, with its own artifacts," — same URL
- **Private by default.** — "Artifacts start private to you." — same URL
- **Legacy cutoff date.** — "Legacy artifacts are artifacts made in a chat before September 16, 2026." — same URL
- **Storage limits: 100 MB / 25,000 records; 20 MB per file (2 MB for SVG); 5,000 files / 1 GB per artifact.** — "By default, an artifact can store up to 100 MB of data and 25,000 documents (saved records), whichever it reaches first." / "Each file can be up to 20 MB (2 MB for SVG images), and an artifact can hold up to 5000 files and 1 GB in total." — same URL
- **Legacy storage limit: 20 MB, text only.** — "Storage has a 20 MB limit per artifact and accepts text only, no images, files, or binary data." — same URL
- **Enterprise default-on dates.** Docs, Slides and Design templates: "On Enterprise plans, they turn on by default on October 15, 2026, and owners can turn them on before then." Data template: "On Enterprise plans, it turns on by default on November 20, 2026, unless an owner has already saved a setting." — same URL
- **File preview cards:** this page does not mention them.

**Announcement:** "Claude can now create and edit files", September 9, 2025. https://www.anthropic.com/news/create-files returns a 308 redirect to https://claude.com/blog/create-files **[extract]**
- **File types.** — "Claude can now create and edit Excel spreadsheets, documents, PowerPoint slide decks, and PDFs" — https://claude.com/blog/create-files
- **Where the files are made.** — "We've given Claude access to a private computer environment where it can write code and run programs" — same URL
- **How files reach the person.** The page describes no preview or card. — "Download your completed files or save directly to Google Drive" — same URL
- **Availability.** — "File creation is now available as a preview for Max, Team, and Enterprise plan users." / "Now generally available for paid plans with network and egress controls (October 21, 2025)." — same URL
- **Security note.** — "This feature gives Claude internet access to create and analyze files, which may put your data at risk." / "Monitor chats closely when using this feature." — same URL

**Anthropic API text editor tool** (the exact-match edit contract the harnesses build on), https://platform.claude.com/docs/en/agents-and-tools/tool-use/text-editor-tool **[exact]**
- **Exact-match requirement.** — "`old_str`: The text to replace (must match exactly, including whitespace and indentation)" — same URL
- **Success result.** — "Successfully replaced text at exactly one location." — same URL
- **Documented error strings.** — "Error: Found 3 matches for replacement text. Please provide more context to make a unique match." / "Error: No match found for replacement. Please check your text and try again." — same URL
- **Recommended practice.** — "**Unique matching:** Make sure replacements match exactly one location to avoid unintended edits." / "Implement a backup system in your application that creates copies of files before allowing Claude to edit them, especially for important or production code." — same URL

---

## 3. Agent panels: file cards, review flows, and what happens when the person edits

### Cursor (its docs now redirect to "Grok Build")
- **Redirects observed 2026-12-07.** https://cursor.com/docs/agent/overview returns 308 to https://docs.grok.com/build/agents-window/agent/overview, and https://cursor.com/help/ai-features/agent returns 308 to https://docs.grok.com/build/agents-window/help/ai-features/agent. The product name on the pages is Grok Build.
- **Edits land live and are reviewed afterwards** (help page) **[exact]**. — "Watch edits appear in the diff view as they happen." / "Review them in the diff view and reject anything you don't want." — https://docs.grok.com/build/agents-window/help/ai-features/agent
- **Checkpoints** (overview page) **[extract]**. — "Agent automatically creates them before making significant changes, capturing the state of all modified files." / "Restoring a checkpoint reverts files only; it does not remove messages from the conversation." / "Checkpoints are stored locally and separate from Git." / "Only use them for undoing Agent changes; use Git for permanent version control." — https://docs.grok.com/build/agents-window/agent/overview
- **When the person edits a file the agent edited:** neither page says what happens (see "Could not confirm").

### Zed
**Docs** (no date shown), https://zed.dev/docs/ai/agent-panel **[extract]**
- **Edited-files summary in the panel.** — "Once the agent has made changes to your project, the panel will surface which files, how many of them, and how many lines have been edited." — same URL
- **Review in a multi-buffer: accept or reject per hunk or all.** — "click the `Review Changes` button (shift-ctrl-r|ctrl-shift-r), which opens a special multi-buffer tab with all changes." / "You can accept or reject each individual change hunk, or the whole set of changes made by the agent." — same URL
- **Inline review per file.** — "Edit diffs can also appear inline in individual files with the same keep/reject hunk controls" / "This temporarily overrides the buffer's git diff while review is active." / "Enable it by setting `agent.single_file_review` to `true` in your settings." — same URL
- **Following the agent.** — "Follow the agent as it reads and edits files by clicking the crosshair icon at the bottom left of the panel." / "Your editor will jump to each file the agent touches." / "You can also hold `cmd`/`ctrl` when submitting a message to automatically follow." — same URL

**Source code** (zed-industries/zed, main branch, fetched 2026-12-07) **[exact]**. This is how Zed handles the person editing a file the agent is working on:
- **The agent's reads are tracked so the model can be told about user edits.** — "Track a buffer as read by agent, so we can notify the model about user edits." — https://github.com/zed-industries/zed/blob/main/crates/action_log/src/action_log.rs
- **Stale-buffer set.** — "Iterate over buffers changed since last read or edited by the model" — same file
- **User edits that don't overlap the agent's unreviewed edits are folded into the review base** (`apply_non_conflicting_edits`; my reading of the code). Overlapping edits set `conflict = true` and are not folded in. — "This edit doesn't intersect with any old edit, so we can apply it to the old text." — same file
- **A failed edit match on a stale file tells the model why.** — " The file has changed on disk since you last read it." — https://github.com/zed-industries/zed/blob/main/crates/agent/src/tools/edit_session.rs
- **If the person has unsaved changes and the agent wants a targeted edit, the person is asked.** — "This file has unsaved changes. Do you want to save or discard them before the agent continues editing?" (options "Save" / "Discard") — https://github.com/zed-industries/zed/blob/main/crates/agent/src/tools/tool_permissions.rs
- **If the person has unsaved changes and the agent wants a full overwrite, the person is asked.** — "This file has unsaved changes and the agent wants to overwrite it." (options include "Overwrite"). The doc comments, joined across lines: "The agent wants to apply targeted edits on top of the current content. Offers Save (persist edits, then edit on top) vs Discard (revert to disk, then edit)." / "The agent wants to overwrite the file's entire contents. Offers Keep (cancel the overwrite to preserve the user's work) vs Discard (reload from disk and let the agent overwrite)." — same file
- **What the model is told when the person keeps their work.** — "The user chose to keep their unsaved changes; the file overwrite was cancelled. Ask the user how they'd like to proceed before retrying." / "The user saved their unsaved changes while the prompt was visible; the file overwrite was cancelled to preserve them. Ask the user how they'd like to proceed before retrying." — https://github.com/zed-industries/zed/blob/main/crates/agent/src/tools/edit_session.rs

### VS Code with GitHub Copilot
**Docs:** "Review code edits", page dated 12/2/2026, https://code.visualstudio.com/docs/copilot/chat/review-code-edits **[extract]**
- **Pending-review working set.** — "supported file edits are tracked as pending review (working set)." — same URL
- **Keep and Undo, per file or per change.** — "Keep retains the changes and clears their pending-review state." / "Undo reverts them without rewinding the agent conversation." / "Select Keep or Undo beside an individual change." / "Keep doesn't stage or commit them." — same URL
- **Changed-files list (the file cards).** — "Open a file from the changed-files list in the Chat view." — same URL
- **Pending edits are already written to disk.** — "Pending edits are already saved to disk, so running your application or tests uses the changed files." — same URL
- **Staging a change keeps it.** — "Staging changes in the Source Control view automatically keeps the corresponding pending edits." — same URL
- **Only the agent's edit tools are tracked.** — "The working set only tracks changes from supported agent edit tools." / "Changes made through terminal commands, scripts, or other untracked tools don't appear." — same URL
- **Auto-accept setting.** The page gives no default value. — "For Local harness sessions, use chat.editing.autoAcceptDelay" / "Hover over the editor overlay controls to stop the countdown." / "If you automatically keep all edits, review the changes before you commit them in Source Control." — same URL
- **Claude and Codex sessions use diffs instead of Keep/Undo.** — "compare diffs instead of keeping or undoing pending edits." — same URL
- **Checkpoints.** — "Checkpoints are enabled by default for supported chat sessions." / "Before processing each request, VS Code creates a snapshot of affected workspace files." / "A checkpoint restores affected workspace files and chat history." It does not reverse "completed terminal commands, network requests, deployments". — same URL
- **The person editing a file that has pending agent edits:** the page does not address it.

---

## 4. How agents are told that the person changed a file

### Claude Code: official docs
**Tools reference** (no date; fetched 2026-12-07), https://code.claude.com/docs/en/tools-reference **[exact]**
- **The read-before-edit rule now depends on the model.** — "**Read-before-edit**: Claude reads the file in the current conversation before editing it, and a read cut short with a [`PARTIAL view` notice](#large-files) doesn't count. Claude Opus 4.6, Claude Haiku 4.5, and older models always require the read. Newer models can edit an unread file when reading it wouldn't need a permission prompt and the Read tool is available." — same URL
- **Exact match.** — "**Match**: `old_string` must appear in the file exactly as written. A single character of whitespace or indentation difference is enough to miss." — same URL
- **Uniqueness.** — "**Uniqueness**: `old_string` must appear exactly once." — same URL
- **Current rule for a file that changed since it was read** (this differs from the 2025 error below). — "A file that changed on disk after Claude last read it can still be edited when `old_string` matches the current content exactly and unambiguously and Claude Code can read the file without prompting. Matching against the file's current content keeps this safe, and the result notes that the file carries other changes so Claude re-reads it before edits that depend on surrounding content. In any other case, such as a stale `old_string` or one that matches more than once without `replace_all`, Claude reads the file again before editing." — same URL
- **Viewing with Bash counts as a read.** — "Claude can also edit a file without a separate Read after viewing it with a Bash command such as `cat` or `grep`." — same URL
- **Write tool.** — "Claude Opus 4.6, Claude Haiku 4.5, and older models always require the read, so a Write to an unread existing file fails with an error." — same URL

**Checkpointing**, https://code.claude.com/docs/en/checkpointing **[exact]** (full page)
- **Snapshots are kept for the 100 most recent checkpoints.** — "Claude Code keeps file snapshots for the 100 most recent checkpoints in a session." — same URL
- **Snapshots are swept after about 30 days.** — "by default about 30 days after the session last saved one" — same URL
- **Restoring can discard the person's own edits.** — "If Claude used its file editing tools on a file in your conversation, restoring code can discard changes you or another session made to that file after the selected checkpoint. Commit or copy the file yourself before you restore. Files that Claude's file editing tools didn't touch stay as they are." — same URL
- **Bash-only changes are not tracked.** — "A file that only Bash commands changed isn't tracked and stays as it is." — same URL
- **Changes are counted per prompt, whoever made them.** — "Under each prompt, the rewind menu counts changes to files Claude had already edited, whatever made them." — same URL
- **The error reference has none of the strings below.** https://code.claude.com/docs/en/errors.md had no match for "modified since read" or "has been modified" (grep on 2026-12-07).

### Claude Code: tool output quoted in user-filed GitHub issues (user reports, not official docs) **[exact as quoted in the issues]**
- **Edit-time error after the file changed since it was read (2025-04-09).** — "File has been modified since read, either by the user or by a linter. Read it again before attempting to write it." — https://github.com/anthropics/claude-code/issues/753
- **Same error reported on Claude Code 1.0.51 (2025-07-15).** — "Observe the error: "File has been modified since read, either by the user or by a linter. Read it again before attempting to write it."" — https://github.com/anthropics/claude-code/issues/3513
- **System reminder injected when a file changed outside the agent (2025-07-25).** — "Note: /path/to/file.json was modified, either by the user or by a linter. Don't tell the user this, since they are already aware. This change was intentional, so make sure to take it into account as you proceed (ie. don't revert it unless the user asks you to). So that you don't need to re-read the file, here's the result of running `cat -n` on a snippet of the edited file:" — https://github.com/anthropics/claude-code/issues/4464
- **Pitfall: reminder size.** The issue is titled ""System reminder" content injection consuming excessive context tokens". — "Claude Code injects their entire contents into the model's context via system reminders" — https://github.com/anthropics/claude-code/issues/4464
- **Pitfall: false positives (2025-08-17).** — "These notifications appear as system-reminders every few seconds, causing edit operations to fail with "File has been modified since read" errors, even though no actual external modifications are occurring." — https://github.com/anthropics/claude-code/issues/5981
- **Pitfall: false positives on large files (2025-10-15).** Issue title: "Read tool falsely reports "file was modified" on large files". — https://github.com/anthropics/claude-code/issues/9614
- **Count.** The GitHub issue search returned 54 issues matching "modified since read" and 57 matching "either by the user or by a linter" in anthropics/claude-code (2026-12-07).

### Agent Client Protocol (Zed's ACP)
https://agentclientprotocol.com/protocol/file-system. No date shown; the examples use protocol version 1. **[extract]**
- **Reads include unsaved editor buffers.** — "The `fs/read_text_file` method allows Agents to read text file contents from the Client's filesystem, including unsaved changes in the editor." — same URL
- **Why these methods exist.** — "These methods enable Agents to access unsaved editor state and allow Clients to track file modifications made during agent execution." — same URL
- **Parameters.** `path` is required ("Absolute path to the file to read"), `line` ("Optional line number to start reading from (1-based)"), `limit` ("Optional maximum number of lines to read"), and `sessionId`. — same URL
- **Writes.** — "The `fs/write_text_file` method allows Agents to write or update text files in the Client's filesystem." / "The Client **MUST** create the file if it doesn't exist." — same URL
- **Capability gate.** — "If `readTextFile` or `writeTextFile` is `false` or not present, the Agent **MUST NOT** attempt to call the corresponding filesystem method." — same URL

### Codex CLI `apply_patch` (openai/codex, main branch, fetched 2026-12-07) **[exact]**
- **A failure when context lines don't match is returned as an error string.** — "Failed to find context '{ctx_line}' in {path}" / "Failed to find expected lines in {}:\n{}" — https://github.com/openai/codex/blob/main/codex-rs/apply-patch/src/file_update.rs
- **Matching is lenient in stages.** — "Matches are attempted with decreasing strictness: exact match, then ignoring trailing whitespace, then ignoring leading and trailing whitespace." — https://github.com/openai/codex/blob/main/codex-rs/apply-patch/src/seek_sequence.rs
- **Final pass folds typographic punctuation to ASCII.** This matters for text typed on phones with smart quotes. The quote is a comment joined across lines: — "Final, most permissive pass – attempt to match after *normalising* common Unicode punctuation to their ASCII equivalents so that diffs authored with plain ASCII characters can still be applied to source files that contain typographic dashes / quotes, etc. This mirrors the fuzzy behaviour of `git apply` which ignores minor byte-level differences when locating context lines." — same file

### Aider SEARCH/REPLACE (Aider-AI/aider, main branch, fetched 2026-12-07) **[exact]**
https://github.com/Aider-AI/aider/blob/main/aider/coders/editblock_coder.py
- **Failure report sent back to the model.** — "# {len(failed)} SEARCH/REPLACE {blocks} failed to match!" / "## SearchReplaceNoExactMatch: This SEARCH block failed to exactly match lines in {path}" — same URL
- **Suggests nearby real lines.** — "Did you mean to match some of these actual lines from {path}?" (uses `find_similar_lines(..., threshold=0.6)`) — same URL
- **Detects edits that were already applied.** — "Are you sure you need this SEARCH/REPLACE block?" / "The REPLACE lines are already in {path}!" — same URL
- **States the rule.** — "The SEARCH section must exactly match an existing block of lines including all white space, comments, indentation, docstrings, etc" — same URL
- **Partial success: only the failed blocks are resent.** — "Don't re-send them." / "Just reply with fixed versions of the {blocks} above that failed to match." — same URL
- **Leniency that is actually used.** Exact match, then leading-whitespace-flexible ("Try being flexible about leading whitespace"), then dropping a spurious leading blank line ("drop leading empty line, GPT sometimes adds them spuriously (issue #25)"), then "..." elision ("Try to handle when it elides code with ..."). The edit-distance fuzzy pass (`similarity_thresh = 0.8`) comes after a bare `return` in `replace_most_similar_chunk`, so it never runs. — same URL

---

## 5. Editor conflict handling and base-version (optimistic concurrency) patterns

### VS Code save conflict (microsoft/vscode, main branch) **[exact]**
- **Triggered by `FileOperationResult.FILE_MODIFIED_SINCE`; the message:** — "Failed to save '{0}': The content of the file is newer. Please compare your version with the file contents or overwrite the content of the file with your changes." — https://github.com/microsoft/vscode/blob/main/src/vs/workbench/contrib/files/browser/editors/textFileSaveErrorHandler.ts
- **Two actions: "Compare" (`workbench.files.action.resolveConflict`) and "Overwrite" (`workbench.files.action.saveIgnoreModifiedSince`).** The diff title: — "{0} (in file) ↔ {1} (in {2}) - Resolve save conflict" — same file
- **Help shown in the compare editor.** — "Use the actions in the editor tool bar to either undo your changes or overwrite the content of the file with your changes." — same file
- **Setting `files.saveConflictResolution`, default `askUser`.** — "A save conflict can occur when a file is saved to disk that was changed by another program in the meantime. To prevent data loss, the user is asked to compare the changes in the editor with the version on disk." Options: "Will refuse to save and ask for resolving the save conflict manually." (`askUser`) / "Will resolve the save conflict by overwriting the file on disk with the changes in the editor." (`overwriteFileOnDisk`) — https://github.com/microsoft/vscode/blob/main/src/vs/workbench/contrib/files/browser/files.contribution.ts

### HTTP conditional requests: RFC 9110, *HTTP Semantics*, June 2022 **[exact]**
- **If-Match prevents lost updates.** — "If-Match is most often used with state-changing methods (e.g., POST, PUT, DELETE) to prevent accidental overwrites when multiple user agents might be acting in parallel on the same resource (i.e., to prevent the "lost update" problem)." — https://www.rfc-editor.org/rfc/rfc9110#section-13.1.1
- **Strong comparison is required.** — "An origin server MUST use the strong comparison function when comparing entity tags for If-Match (Section 8.8.3.2), since the client intends this precondition to prevent the method from being applied if there have been any changes to the representation data." — same URL
- **On mismatch: don't apply, and answer 412.** — "An origin server that evaluates an If-Match condition MUST NOT perform the requested method if the condition evaluates to false. Instead, the origin server MAY indicate that the conditional request failed by responding with a 412 (Precondition Failed) status code." — same URL
- **The same change already applied counts as success.** This is the idempotent-retry case. — "Alternatively, if the request is a state-changing operation that appears to have already been applied to the selected representation, the origin server MAY respond with a 2xx (Successful) status code" — same URL
- **412 Precondition Failed.** — "The 412 (Precondition Failed) status code indicates that one or more conditions given in the request header fields evaluated to false when tested on the server (Section 13). This response status code allows the client to place preconditions on the current resource state (its current representations and metadata) and, thus, prevent the request method from being applied if the target resource is in an unexpected state." — https://www.rfc-editor.org/rfc/rfc9110#section-15.5.13
- **The "lost update" problem is named at 5 places in the RFC text** (grep count, lines 3383–6057 of rfc9110.txt). — https://www.rfc-editor.org/rfc/rfc9110.txt

---

## 6. Plain-text editing on phones: patterns and pitfalls

### iOS / UIKit text traits (Apple Developer documentation, read through its JSON) **[exact]**
- **`smartQuotesType` (iOS 11.0+): on by default for most keyboard types.** — "Use this property to configure whether UIKit replaces straight apostrophes and quotation marks with region-specific glyphs. The default value of this property is default, which selectively enables smart quotes based on the keyboard type." — https://developer.apple.com/documentation/uikit/uitextinputtraits/smartquotestype
- **`smartDashesType` (iOS 11.0+).** — "Use this property to configure whether UIKit converts two hyphens into an en-dash and three hyphens into an em-dash automatically. The default value of this property is default, which selectively enables smart dashes based on the keyboard type." — https://developer.apple.com/documentation/uikit/uitextinputtraits/smartdashestype
- **`smartInsertDeleteType` (iOS 11.0+).** — "Use this property to configure whether UIKit may insert an extra space after a paste operation or delete one or two spaces after a cut or delete operation." — https://developer.apple.com/documentation/uikit/uitextinputtraits/smartinsertdeletetype
- **`autocorrectionType`: usually on by default.** — "With autocorrection enabled, the text object tracks unknown words and suggests a more suitable replacement candidate to the user, replacing the typed text automatically unless the user explicitly overrides the action." / "The default value for this property is default, which for most input methods results in autocorrection being enabled." — https://developer.apple.com/documentation/uikit/uitextinputtraits/autocorrectiontype
- **`autocapitalizationType`: defaults to sentences.** — "This property determines at what times the Shift key is automatically pressed, thereby making the typed character a capital letter. The default value for this property is sentences." — https://developer.apple.com/documentation/uikit/uitextinputtraits/autocapitalizationtype
- **`spellCheckingType` (iOS 5.0+).** — "The default value for this property is default, which enables spell-checking when autocorrection is also enabled. The value in this property overrides the spell-checking setting set by the user in Settings > General > Keyboard." — https://developer.apple.com/documentation/uikit/uitextinputtraits/spellcheckingtype
- **Keyboard covering the caret: `keyboardLayoutGuide` (iOS 15.0+).** — "A layout guide that tracks the keyboard’s position in your app’s layout." — https://developer.apple.com/documentation/uikit/uiview/keyboardlayoutguide
- **Autosave and safe-save in Apple's document framework: `UIDocument`.** — "Automatic saving of document data at opportune moments and support for dealing with suspend behaviors" / "Safe-saving of document data by writing data first to a temporary file and then replacing the current document file with it" / "Support for discovering conflicts between different versions of a document" / "Coordinated reading and writing of document files automatically integrated with cloud services" — https://developer.apple.com/documentation/uikit/uidocument
- **`autosave(completionHandler:)`.** — "UIDocument periodically invokes this method to initiate a save operation if there are unsaved changes." — https://developer.apple.com/documentation/uikit/uidocument/autosave(completionhandler:)

### Android `InputType` (Android Developers reference) **[exact]**
- **`TYPE_TEXT_FLAG_NO_SUGGESTIONS`, with Google's warning against it.** — "the input method does not need to display any dictionary-based candidates." / "It overrides the TYPE_TEXT_FLAG_AUTO_CORRECT value when set. Please avoid using this unless you are certain this is what you want. Many input methods need suggestions to work well, for example the ones based on gesture typing. Consider clearing TYPE_TEXT_FLAG_AUTO_CORRECT instead if you just do not want the IME to correct typos." / "Most IMEs will also take this to mean they do not need to try to auto-correct" — https://developer.android.com/reference/android/text/InputType
- **`TYPE_TEXT_FLAG_AUTO_CORRECT` (constant 32768, 0x00008000): Android autocorrects only when the app asks**, the opposite of the iOS default. — "Without this flag, the IME will not try to correct typos." — same URL
- **`TYPE_TEXT_FLAG_MULTI_LINE` (131072, 0x00020000).** — "If this flag is not set, the text field will be constrained to a single line." — same URL
- **`TYPE_TEXT_FLAG_CAP_SENTENCES` (16384, 0x00004000).** — "capitalize the first character of each sentence." — same URL

### Android software keyboard insets ("Control and animate the software keyboard", last updated 2026-12-04 UTC) **[exact]**
- **Prerequisite: edge-to-edge layout.** — "Before setting up control and animation for the software keyboard, configure your app to display edge-to-edge." — https://developer.android.com/develop/ui/views/layout/sw-keyboard
- **Backward compatibility.** — "Note: To achieve the best backward compatibility with this AndroidX implementation, set android:windowSoftInputMode="adjustResize" to the activity in your AndroidManifest.xml file." The IME height is read from `WindowInsetsCompat.Type.ime()` insets in the code sample. — same URL
- **New on API level 37.2.** — "From API level 37.2 and higher, applications that use the default window layout adjustments (such as SOFT_INPUT_ADJUST_RESIZE or SOFT_INPUT_ADJUST_PAN when showing the IME using WindowInsetsController.show(WindowInsets.Type.ime()) ) without implementing a custom WindowInsetsAnimationCompat.Callback can benefit from system-level synchronized frame-by-frame animations." — same URL
- **Compose.** — "Note: No action is required for Jetpack Compose developers; Compose handles software keyboard animations" — same URL

### Web: the keyboard covering content, and IME composition (MDN, from mdn/content source) **[exact; macros stripped]**
- **Default viewport behaviour and the `interactive-widget` viewport meta.** — "By default, the virtual keyboard only resizes the visual viewport, which doesn't affect the layout of the page." / "resizes-visual: The visual viewport gets resized by the interactive widget. This is the default." / "resizes-content: The viewport gets resized by the interactive widget." / "overlays-content: Neither the viewport nor the visual viewport gets resized by the interactive widget." / `<meta name="viewport" content="interactive-widget=resizes-content" />` — https://developer.mozilla.org/en-US/docs/Web/HTML/Reference/Elements/meta/name/viewport
- **VirtualKeyboard API: experimental, secure contexts only.** — "Web browsers usually deal with virtual keyboards on their own, by adjusting the viewport height and scrolling to input fields when focused." / "With the VirtualKeyboard API, the keyboard still appears and disappears as necessary when form controls are focused, but the viewport does not change, and you can use JavaScript and CSS to adapt your layout." / "The `keyboard-inset-*` CSS environment variables provide information about the virtual keyboard's position and size." — https://developer.mozilla.org/en-US/docs/Web/API/VirtualKeyboard_API
- **VisualViewport.** — "The VisualViewport interface of the CSSOM view API represents the visual viewport for a given window." — https://developer.mozilla.org/en-US/docs/Web/API/VisualViewport
- **IME composition events.** — "The compositionstart event is fired when a text composition system such as an input method editor starts a new composition session." / "For example, this event could be fired after a user starts entering a Chinese character using a Pinyin Input method editor." — https://developer.mozilla.org/en-US/docs/Web/API/Element/compositionstart_event
- **`isComposing`: lets key handlers skip keys typed mid-composition.** — "The KeyboardEvent.isComposing read-only property returns a boolean value indicating if the event is fired within a composition session, i.e., after compositionstart and before compositionend." — https://developer.mozilla.org/en-US/docs/Web/API/KeyboardEvent/isComposing

### Web editor components
- **CodeMirror 6 homepage ("Mobile Support")** **[extract]**. — "Use the platform's native selection and editing features on phones." — https://codemirror.net/
- **CodeMirror on large documents (vendor claim, no number on the page; a linked example is named "million").** — "Remains responsive even on huge documents and long lines." — https://codemirror.net/ **[extract]**
- **CodeMirror accessibility and bidi** **[extract]**. — "Works well with screen readers and keyboard-only users." / "Support mixing of right-to-left and left-to-right text." — https://codemirror.net/
- **CodeMirror line endings: round-tripping needs a configured separator.** — "The line separator to use. By default, any of "\n", "\r\n" and "\r" is treated as a separator when splitting lines, and lines are joined with "\n"." / "When you configure a value here, only that precise separator will be used, allowing you to round-trip documents through the editor without normalizing line separators." — https://github.com/codemirror/state/blob/main/src/state.ts (`EditorState.lineSeparator`) **[exact]**
- **Monaco on mobile (README FAQ)** **[exact]**. — "**Is the editor supported in mobile browsers or mobile web app frameworks?**" Answer: "No." — https://github.com/microsoft/monaco-editor/blob/main/README.md
- **VS Code/Monaco large-file thresholds: 20 MB or 300K lines; 256M-character heap limit** **[exact]**. — `LARGE_FILE_SIZE_THRESHOLD = 20 * 1024 * 1024; // 20 MB` / `LARGE_FILE_LINE_COUNT_THRESHOLD = 300 * 1000; // 300K lines` / `LARGE_FILE_HEAP_OPERATION_THRESHOLD = 256 * 1024 * 1024; // 256M characters, usually ~> 512MB memory usage` — https://github.com/microsoft/vscode/blob/main/src/vs/editor/common/model/textModel.ts
- **VS Code encoding and EOL settings** **[exact]**. — `files.encoding`: "The default character set encoding to use when reading and writing files. This setting can also be configured per language." / `files.autoGuessEncoding`: "When enabled, the editor will attempt to guess the character set encoding when opening files." / `files.eol`: "The default end of line character." — https://github.com/microsoft/vscode/blob/main/src/vs/workbench/contrib/files/browser/files.contribution.ts
- **Cross-reference.** Codex's patch matcher folds typographic dashes and quotes to ASCII before giving up (section 4). This is one shipped mitigation for smart punctuation getting into files.

---

## 7. Real-time co-editing in shipped products, and when OT or CRDTs were judged worth it

### Figma: "How Figma's multiplayer technology works", Evan Wallace, October 16, 2019 (date via WebFetch) **[exact]**
https://www.figma.com/blog/how-figmas-multiplayer-technology-works/
- **Why not OT.** — "As a startup we value the ability to ship features quickly, and OTs were unnecessarily complex for our problem space." / "Since Figma isn't a text editor, we didn't need the power of OTs and could get away with something less complicated." / "They result in a combinatorial explosion of possible states which is very difficult to reason about." — same URL
- **Why not true CRDTs: the server is the authority.** — "CRDTs are designed for decentralized systems where there is no single central authority to decide what the final state should be." / "Since Figma is centralized (our server is the central authority), we can simplify our system by removing this extra overhead and benefit from a faster and leaner implementation." — same URL
- **Last-writer-wins, ordered by the server.** — "This approach is similar to a last-writer-wins register in CRDT literature except we don’t need a timestamp because the server can define the order of events." — same URL
- **The client keeps its own unacknowledged changes.** — "conflicting changes will sometimes “flicker” when older acknowledged values temporarily overwrite newer unacknowledged ones." / "So we want to discard incoming changes from the server that conflict with unacknowledged property changes." — same URL
- **Text (paraphrase, [extract]).** Concurrent edits to one text value end as one client's version: "AB" or "BC", never "ABC". The post says this is acceptable because Figma is a design tool, not a text editor. — same URL

### Zed: "How CRDTs make multiplayer text editing part of Zed's DNA", Nathan Sobo, December 1, 2022 (date via WebFetch) **[exact]**
https://zed.dev/blog/crdts
- **CRDTs chosen over OT.** — "We experimented with this approach when we first explored collaborative editing back in 2017, but we ultimately chose to work with an alternative theoretical framework called Conflict-Free Replicated Data Types (CRDTs), which we found to be more powerful and intuitive." — same URL
- **Cost of OT.** — "defining a correct and performant function that can transform operations is non-trivial, and was the subject of a whole subdiscipline of computer science research known as Operational Transformation, or OT." — same URL
- **Commutativity through logical locations.** — "we structure our data so that concurrent operations are inherently commutative, allowing us to apply them directly on any replica without transformation." / "The key is to express edits in terms of logical locations rather than absolute offsets." — same URL
- **Undo per participant.** — "Each participant needs their own undo stack." / "In practice, we currently only allow users to undo their own operations, but we may eventually introduce the ability to undo operations of collaborators." — same URL
- **Number [extract].** Zed was "135k lines of Rust" at the time. The post gives no performance figures. — same URL

### Google Docs: OT plus a server protocol, John Day-Richter, September 22 and 23, 2010 **[exact]**
- **Conflict resolution post (Wednesday, September 22, 2010).** — "The algorithm that we use to handle these shifts is called operational transformation (OT)." — https://drive.googleblog.com/2010/09/whats-different-about-new-google-docs_22.html
- **"Making collaboration fast" (Thursday, September 23, 2010).** — "In Google Docs, the first problem is handled by operational transformation and the second problem is handled by the collaboration protocol, which is the subject of this post." — https://drive.googleblog.com/2010/09/whats-different-about-new-google-docs.html
- **Client state.** — "To collaborate in Google Docs, each client keeps track of four pieces of information: The number of the most recent revision sent from the server to the client." Another item in the list: "Any changes that have been made locally, sent to the server, but not yet acknowledged by the server." — same URL
- **Only one change in flight at a time.** — "we never send more than one pending change at a time." — same URL

### Ink & Switch: "Upwelling: Combining real-time collaboration with version control for writers", March 2023 (McKelvey, Jenson, Wagner, Cook, Kleppmann) **[exact]**
https://www.inkandswitch.com/upwelling/
- **Private drafts merged when ready.** — "It allows co-authors to collaborate in real time when they wish to, but it also supports work on private drafts that can be shared and merged only when their authors are ready." — same URL
- **The "fishbowl effect".** — "We use the term “fishbowl effect” to refer to this downside of real-time collaboration: a writer’s feeling of being watched or interrupted in their workflow by collaborators." / "Writers often prefer to initially ideate in private and share the result with their collaborators later, when they are ready." — same URL
- **The trade-off of divergence.** — "While working on separate versions of a document has the benefit of giving writers space to experiment in private and avoid the fishbowl effect, it has the downside that prolonged periods of divergence lead to a greater risk of conflicts." — same URL
- **Kinds of conflict.** — "Syntactic conflicts are often possible to detect technically, such as when one user edits a sentence that another deletes, or when two users replace the same word." / "Perhaps, in the future, AI tools will be advanced enough to automatically detect (and perhaps even resolve) such semantic conflicts." — same URL
- **Model and substrate.** — "Continuing the Git analogy, the stack is like the main branch of a repository, and merging an Upwelling layer is like merging a branch or pull request." / "Upwelling’s collaboration features are built on top of the Automerge CRDT, which we use to track every single edit made to a document." — same URL

### Ink & Switch: Patchwork (project dated 2024–2026) **[exact]**
- **Notebook entry "07 · AI bots in version control" (2024 Mar 19): bot edits go on a branch.** — "It puts changes on a branch, which you can choose to partially or completely merge—just like you would suggestions from a human coauthor." / "The changes are highlighted in a diff to help you review." — https://www.inkandswitch.com/patchwork/notebook/2024-version-control/07/
- **Provenance and rationale.** — "Once you accept edits from a bot, the history timeline also shows which edits came from the bot." / "We’ve also built variants of this system where the bot leaves comments with edit rationale, and have found that helpful for understanding whether to accept a particular edit." — same URL
- **Bots are versioned prompts.** — "Bots can be shared, edited, and versioned just like regular documents—for example, you can view the history of a prompt, or use a branch to try a new variant of a prompt." — same URL
- **Project page ("Project 030 2024–2026").** — "Patchwork is an exploration of version control for writing and beyond." — https://www.inkandswitch.com/project/patchwork/

### Yjs and Automerge on text performance (vendor claims)
- **Yjs README** **[exact]**. — "Shared types are common data types like `Map` or `Array` with superpowers: changes are automatically distributed to other peers and merged without merge conflicts." / "It scales well with an unlimited number of users and is well suited for even large documents." The README links its author's benchmark repo, https://github.com/dmonad/crdt-benchmarks. — https://github.com/yjs/yjs/blob/main/README.md
- **Automerge 2.0 announcement** **[exact]**: text is the hard case. — "One of the most challenging benchmarks for CRDTs is realtime text collaboration. That’s because a long editing session can result in hundreds of thousands of individual keystrokes to record and synchronize." — https://automerge.org/blog/automerge-2/
- **Insert benchmark** (about 260k operations from a recorded paper-writing trace; time in ms / memory in bytes) **[exact]**. Automerge 0.14: ~500,000 / ~1,100,000,000. Automerge 1.0.1: 13,052 / 184,721,408. Automerge 2.0.1: 1,816 / 44,523,520. Yjs: 1,074 / 10,141,696. Automerge 2.0.2-unstable: 661 / 22,953,984. — same URL
- **Size on disk (bytes)** **[exact]**. Plain text 107,121; Automerge 2.0: 129,062; Automerge 0.14: 146,406,415. — "encoding a full history for the document with only 30% overhead" / "The naive JSON encoding often used circa Automerge 0.14 could exceed 1,300 bytes per character." — same URL
- **Load benchmark** (about 260k operations, ms) **[exact]**. Automerge 1.0.1: 590; 2.0.1: 593; 2.0.2-unstable: 438. — same URL
- **Overall speed claim.** — "The result is a codebase that is hundreds of times faster than past releases, radically more memory efficient, better tested, and more reliable." — same URL
- **Automerge 3.0 (July 2025)** **[exact]**. — "Now, in Automerge 3.0, we’ve cut that down memory usage by over 10x, sometimes dramatically more" / "For example, pasting Moby Dick into an Automerge 2 document consumes 700Mb of memory, in Automerge 3 it only consumes 1.3Mb!" / "(we recently had an example of a document which hadn’t loaded after 17 hours loading in 9 seconds!)" — https://automerge.org/blog/automerge-3/

---

## Conflicts between sources, and caveats

- **Claude Code's stale-file rule changed.** The 2025 GitHub issues quote a hard error on any change since the file was read: "File has been modified since read, either by the user or by a linter. Read it again before attempting to write it." The current tools reference says a stale file "can still be edited when `old_string` matches the current content exactly and unambiguously". The docs page is undated, so when the change happened is unknown. The error and system-reminder strings appear only in user-filed issues, not in official docs.
- **Cursor's docs now redirect to Grok Build docs** (docs.grok.com), and forum search results carry "Grok - Community Forum" titles. Older Cursor-branded sources may describe a different product state.
- **ChatGPT Canvas is being retired from current models.** It launched as an "early beta" (2024-10-03). It was "not supported within o3-pro" (2025-06-10) and "will no longer be available in GPT-5.5 Instant or GPT-5.5 Thinking" (2026-05-28), with legacy-model access "for a limited time".
- **"Pending review" does not mean "unsaved".** VS Code ("Pending edits are already saved to disk") and Grok Build/Cursor ("Watch edits appear in the diff view as they happen") write agent edits to disk before the person reviews them. Zed edits the open buffers and asks Save/Discard (targeted edit) or Overwrite/Keep (full overwrite) when the person has unsaved changes.
- **Benchmarks are vendor-run.** Automerge's own table includes Yjs. Yjs points to its author's benchmark repo. Neither is independent.
- **The three co-editing designs reached different conclusions.** Figma rejected both OT and true CRDTs (not a text editor; a central server; last-writer-wins). Google Docs used OT plus a server protocol with one pending change in flight. Zed chose CRDTs for text after trying OT in 2017. Upwelling and Patchwork argue for private drafts and branches over live keystroke sharing (the "fishbowl effect"), and Patchwork routes AI edits onto branches.
- **Aider's code contains a fuzzy matcher (`similarity_thresh = 0.8`) that is unreachable.** Only the 0.6 "Did you mean" suggestion is live. Secondary write-ups that describe Aider as fuzzy-applying edits would conflict with the code.

## Could not confirm

1. **OpenAI help-centre canvas article.** The URL tried, https://help.openai.com/en/articles/9930697-what-is-the-canvas-feature-in-chatgpt-and-how-do-i-use-it, returned 404. Official wording on "show changes", the direct-editing UI, and canvas on the mobile apps was not confirmed. A community bug report claims older canvas versions are hidden on the Mac and Android apps; that is unverified.
2. **What OpenAI's 18% figure measures.** WebFetch attributed it to targeted edits; the full paragraph could not be pulled verbatim because of the tool's quote limit. The verbatim wording after "…select text through the interface" ("otherwise favoring rewrites") was also only paraphrased by the tool. Re-check on the page.
3. **Claude artifacts.** No official description was found of the "update" (targeted string replacement) versus "rewrite" mechanism, of file preview cards in Claude's apps, or of mobile file previews. Anthropic's June 2024 artifacts launch post was not fetched.
4. **Cursor / Grok Build.** Per-hunk accept/reject, a documented "Keep/Undo", and what happens when the person edits a file the agent edited are not in the two docs pages read. A search-result summary mentioned a "Last Agent Turn" scope in the Changes tab (release notes 3.22) and a May 2026 forum post on session-level Review. Neither was fetched; both are unverified.
5. **Zed docs** do not describe user-edit handling (only the source code does) and document no auto-accept setting.
6. **VS Code.** The default value of `chat.editing.autoAcceptDelay` is not given on the page, and the page does not cover the person editing a file that has pending agent edits.
7. **Claude Code.** The exact current wording of the "file carries other changes" note in Edit results, and whether the "was modified, either by the user or by a linter" reminder still ships, were not confirmed. The only sources are 2025 user issues.
8. **CodeMirror 6.** No statement about IME or composition was found on the homepage, and no numeric large-document claim (only the example name "million"). No primary write-up was fetched on how CJK IME composition breaks naive editors; only the MDN event definitions above.
9. **File-format details.** BOM-preservation specifics (for example VS Code's `utf8bom` handling) were not confirmed beyond the `files.encoding` description. No Android counterpart to the iOS smart-quotes and smart-dashes traits was found in `InputType`.
10. **Shipped mobile apps.** Autosave and draft behaviour in specific apps (Apple Notes, Google Keep, iA Writer, and so on) was not researched. Only Apple's `UIDocument` framework docs were read.
11. **Patchwork in 2025.** No 2025 essay was found, only the 2024 notebook entries and the project page dated 2024–2026. A search snippet says entry 06 "Simple branching" allows "no branching from branches"; it was not fetched.
12. **Dates and other sources.** The Automerge 2.0 post date was not captured. Yjs's docs site (docs.yjs.dev) and the dmonad/crdt-benchmarks numbers were not fetched. Nothing on Google Docs' current (post-2010) OT implementation was found. Monaco's README gives no reason or date for its "No." on mobile.

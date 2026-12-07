# Research for "No work left behind" (CO-72, UI-45): papers and findings

2026-12-07. This is the research for entry 4 of DESIGN-SECOND-PASS.md, which becomes DESIGN-COMPUTE.md §36.4, "What the research shows".

**Where the notes are.** Each paper has a notes file in factury's research/papers/.
- 23 papers are new. One paper already in factury is used again: aidev-agent-prs-2601.15195.md, which gained an "entry 4" section.
- README.md has 24 new rows, all dated 2026-12-07.
- PDFs are kept only for the seven CC BY papers.

**How the numbers were checked.** Every number below was checked against the paper's own PDF.
- Page numbers follow each note: PDF pages for arXiv papers, and printed pages where the note says so.
- "Our arithmetic" marks the one figure the paper doesn't state itself.

**What isn't used.** Sources I couldn't read, or read and didn't file, are listed at the end, and nothing here relies on them.

## 1. Pull request abandonment, nudging and stale bots

**Li, Yu, Wang, Yin, Li and Wang, "Are You Still Working on This? An Empirical Study on Pull Request Abandonment", IEEE TSE 48(6), 2022.** Note: pr-abandonment-2022.md. We read the authors' copy, and pages are that copy's own.
- **Most people just leave.** More than 65% of contributors who couldn't finish a pull request said they "just left" it (p. 11).
- **Integrators' costs.** The top costs of that silence were a cluttered pull request list (64.0%), wasted review effort (62.7%) and extra attention to close safely (57.3%) (p. 8, Table 4).
- **Closing on inactivity is risky.** Integrators say an author may only be away for a while, and a mistaken close demotivates them. So they first remind, with labels or @-mentions, and close only when sure (p. 9).
- **Abandoned work keeps its value:**
  - 66.7% of integrators assign a successor;
  - 42.3% see volunteers pick the work up;
  - 60.2% close it to clean the list;
  - 84.6% of contributors would pick up someone else's abandoned pull request, depending on the case (pp. 9 to 10).
- **The top reasons are waiting and time.** No answer from integrators led (42.4%), then lack of time (36.6%) and the pull request going obsolete (32.8%). 13.4% blamed the tedious rebase-and-update process (p. 7, Table 3).
- **What the authors recommend.** A stated policy for the wait before a reminder and before a close, and a bot reminder when the expected wait is passed (p. 12). They test neither.

**Khatoonabadi, Costa, Abdalkareem and Shihab, "On Wasted Contributions: Understanding the Dynamics of Contributor-Abandoned Pull Requests", arXiv 2110.15447v2 (TOSEM 32(1), 2023).** Note: wasted-contributions-2110.15447.md.
- **Scale.** 4,450 abandoned pull requests among 265,325 contributor pull requests in ten projects (p. 1).
- **Abandonment is silent.** "In most cases, the contributor has abandoned the PR without any explanation" (p. 16).
- **Why work was abandoned**, in a sample of 354:
  - difficulty addressing review comments, 45.8%;
  - no review, 22.6%;
  - CI failures, 20.9%;
  - merge issues, 14.1%;
  - no answer, 9.3%;
  - approved but never merged, 6.5% (p. 17, Table 7).
- **Waiting turns finished work stale.** Long reviews left pull requests outdated, so authors faced rebases and conflicts (p. 18).
- **What maintainers do.** 6 of 16 had a practice: recurring triage meetings (4), or bots that follow up and close (2). One bot pings the code's owners after a week and the submitter weeks later (p. 20). One maintainer said closer-bots can't solve the problem "(or make it worse)" (p. 22).

**Rahman, Akter, Billah, Codabux and Roy, "Why Do Pull Requests Go Silent? Uncovering the Barriers to Contribution Completion in Open-Source Code Review", arXiv 2609.22625v1 (a preprint).** Note: pr-go-silent-2609.22625.md, with its PDF.
- **Data.** 14,234 stalled pull requests and 164,562 review comments from 19 repositories that use stale-bot workflows (p. 1).
- **Most stalls are coordination failures.** They make up 76.60% of pull-request-level stall reasons:
  - no interaction, 17.80%;
  - author unresponsive, 15.40%;
  - reviewer unresponsive, 14.93%;
  - missing feedback, 11.93% (p. 8).

  More stalls wait on the reviewer (32.86%) than on the author (20.27%) (p. 15).
- **Done work waiting to merge.** "Final approval pending" is 14.39% of code-level stall reasons: work that looks done and waits only for an approval or a merge (p. 12).
- **What the authors advise:**
  - "Time-based stale detection is insufficient" (p. 21).
  - Tools should say whether a pull request waits on a person, a fix, a dependency, a decision or a merge (p. 14).
  - Failing CI needs diagnosis, "not merely a reminder" (p. 20).
  - Any close or nudge needs "a clear path for reactivation" (p. 21).
- **Who came back.** 39.56% of 7,042 contributors with a stalled pull request returned, and reviewers re-engaged in 20.99% of cases. There is no comparison group (p. 16).

**Maddila, Upadrasta, Bansal, Nagappan, Gousios and van Deursen, "Nudge: Accelerating Overdue Pull Requests Towards Completion", arXiv 2011.12468v5 (TOSEM 32(2), 2023).** Note: nudge-2011.12468.md.
- **The randomized trial**, on 12,356 overdue pull requests in 147 repositories. Average lifetime was:
  - 197.2 h with no reminder;
  - 112.6 h with the lifetime model alone (−42.9%);
  - 77.7 h with the full service (−60.62%) (p. 23, Table 4).
- **Reminders that ignored context were disliked.**
  - With the lifetime model alone, 53% of verdicts were negative (2,062 of 3,891).
  - With the full service, 73% were positive (3,199 of 4,383, counting unanswered ones) (p. 24).
  - In an earlier version, 86 of 119 negative verdicts came from ignoring recent activity (p. 13).
- **One reminder per pull request.** Nudge sends at most one (pp. 8, 26) and holds it back if anyone acted in the last 24 h (p. 8). Users disagreed on whether to wait 24 h or 48 h (p. 25).
- **The blocker varies.** Of 200 pull requests at least 14 days old, 130 waited on the author and 70 on reviewers (p. 14). A reminder sent to the wrong person was judged useless (p. 24).
- **At scale.** 210,000 notifications on 8,000 repositories: 71.5% resolved positively and 83.65% closed within a week, with no control group (pp. 25 to 26). Abandonment counts as a good end state (p. 24).

**Wessel, Steinmacher, Wiese and Gerosa, "Should I Stale or Should I Close? An Analysis of a Bot that Closes Abandoned Issues and Pull Requests", BotSE 2019.** Note: should-i-stale-2019.md.
- **Settings.** The defaults are 60 days to stale and 7 days to close. Projects set pull requests to go stale after a median of 14 days (quartiles 14 and 30) (p. 2).
- **Auto-close stays on.** 77 of 765 projects turned automatic closing off, and 688 (about 90%) kept it (p. 2).
- **Waiting isn't staleness.** Among configurations with pull-request-specific settings, "on hold", "needs review" and "waiting for CLA pass" were each exempt from staling in 59 (58.4%), and "maybe later" in 8 (7.9%) (p. 3).
- **Backlogs.** One project lowered its threshold step by step "to avoid overloading the project" with stale items to inspect at once (p. 4).

**Khatoonabadi, Costa, Mujahid and Shihab, "Understanding the Helpfulness of Stale Bot for Pull-based Development: An Empirical Study of 20 Large Open-Source Projects", arXiv 2305.18150v1 (TOSEM 33(2), 2024).** Note: stale-bot-2305.18150.md.
- **A short gain, then losses.** After adopting the bot, projects closed 15% more pull requests in the first month. By the end of the first year they closed 10% fewer and merged 24% fewer. They also had 14% fewer active contributors each month (p. 11). These come from interrupted time series, so they are associations, not proven causes (p. 19).
- **Faster review for some.** Pull requests that were merged got a 21% faster first review. The authors read this as maintainers favouring likely merges "at the cost of leaving the remaining PRs to linger" (p. 11).
- **Thresholds and bankruptcy.** Thresholds ran from 14 to 270 days to stale and from 5 to 90 days to close (p. 8). In June 2016 DefinitelyTyped declared "bankruptcy" and closed its whole backlog (p. 2).

**Wessel, Wiese, Steinmacher and Gerosa, "Don't Disturb Me: Challenges of Interacting with Software Bots on Open Source Software Projects", arXiv 2103.13950v1 (CSCW 2021).** Note: dont-disturb-me-2103.13950.md, with its PDF.
- **Noise is the central complaint.** 12 of 21 interviewees raised it. The behaviours behind it were frequency and timing (8), verbosity (5) and unrequested tasks (4) (pp. 7, 10 to 11).
- **What noise does.** It leads to information overload (7) and disrupts communication (6) and workflow (5). People miss comments from humans (pp. 12 to 13).
- **Stale bot is the named example.** On install it comments on every inactive pull request, "a lot of noise for everyone who is watching" (p. 12).
- **What people asked for.** Status information rather than comments, opt-in bots, a way to pause or turn a bot off, filters, and agency (pp. 8, 11, 16).

## 2. AI agent pull requests left unmerged

**Hao Li, Haoxiang Zhang and Ahmed E. Hassan, "The Rise of AI Teammates in Software Engineering (SE) 3.0" (the AIDev paper), arXiv 2507.15003v1, July 2025.** Note: aidev-ai-teammates-2507.15003.md.
- **The dataset.** 456,535 agent pull requests from 47,303 developers in 61,453 repositories (p. 2).
- **Merged share in AIDev-pop:**

  | Author | Merged |
  |---|---|
  | Human | 76.8% |
  | Codex | 65.3% |
  | Claude Code | 52.5% |
  | Cursor | 51.4% |
  | Devin | 48.9% |
  | Copilot | 38.2% |

  (p. 12, Table 5).
- **Still open when the data was collected**, by our arithmetic on Table 5:

  | Author | Still open |
  |---|---|
  | Copilot | 29.7% |
  | Cursor | 27.1% |
  | Claude Code | 14.8% |
  | Codex | 13.4% |
  | Devin | 2.7% |
  | Human | 7.1% |

  (p. 12).
- **Median time to close:**
  - Accepted pull requests: Codex 0.3 h, human 3.9 h, Copilot 17.2 h.
  - Rejected agent pull requests: 1.1 h to 4.6 h for four agents (Devin 93.9 h), against 27.6 h for human pull requests (p. 12).
- **Little review.** 58.2% of agent pull requests had no explicit review (p. 13). The authors see "a growing imbalance between PR submission rates and review capacity" (p. 12).

**Alam, Mondal and Roy, "Why Are AI Agent–Involved Pull Requests (Fix-Related) Remain Unmerged? An Empirical Study", arXiv 2602.00164v1 (MSR 2026).** Note: agent-fix-prs-unmerged-2602.00164.md, with its PDF.
- **Outcomes.** Of 8,106 agent fix pull requests, 65.0% were merged, 26.1% closed unmerged and 8.9% (726) still open (p. 3).
- **Still open, by agent:** Copilot 21.8%, Claude Code 20.9%, Cursor 11.2%, Codex 4.2% and Devin 3.0% (p. 3).
- **Why 326 sampled closed-unmerged pull requests were closed:**
  - another pull request had already fixed it, 22.1%;
  - test failures, 18.1%;
  - auto-closed for inactivity, 9.2%;
  - review never finished, 5.5%;
  - no review at all, 4.6%;
  - no stated reason, 4.0% (pp. 3 to 4).

**Watanabe, Li, Kashiwa, Reid, Iida and Hassan, "On the Use of Agentic Coding: An Empirical Study of Pull Requests on GitHub", arXiv 2509.14745v3 (accepted at TOSEM).** Note: agentic-coding-prs-2509.14745.md, with its PDF.
- **Merges.** 83.8% of 567 Claude Code pull requests were merged, against 91.0% of human ones. Median time to merge was 1.23 h against 1.04 h (pp. 9 to 10).
- **Open ones left out.** 54 of 797 pull requests were still open and were excluded. The authors call this a survival bias (pp. 5, 21).
- **Why 92 were rejected:**
  - 64.1% closed with no explanatory comment;
  - 12.0% already done by other pull requests or developers;
  - 3.3% obsolete;
  - 2.2% closed for inactivity;
  - 1.1% for merge conflicts (p. 11, Table 3).
- **The authors' advice.** Automate rebases, conflict resolution and replies to staleness warnings, since valid pull requests "become unmergeable as the target branch evolves" (p. 18).

**Peralta et al., "Why Are Agentic Pull Requests Merged or Rejected? An Empirical Study", arXiv 2605.22534v1 (MSR 2026).** Note: agentic-prs-merged-or-rejected-2605.22534.md. The PDF states CC BY-NC-ND, so we keep no copy.
- **Data.** 11,048 closed agent pull requests (6,774 merged, 4,274 rejected), 9,799 of them with human comments (p. 2).
- **Why 353 sampled rejections happened:**
  - 35.7% were agentic failures;
  - 31.2% were workflow closes (duplicates, superseded changes, inactivity);
  - 33.1% had no observable rationale, "often caused by silent repository behaviors (e.g., PRs closed without comments)" (p. 3).
- **Merges that needed a person.** 15.4% of merged pull requests (56 of 364) needed reviewer feedback or reviewer commits (pp. 3 to 4). That was 59.2% for Copilot (29 of 49) and 23.4% for Devin (25 of 107), against 1 of 167 for Codex (p. 4).
- **The authors' advice.** Evaluations should "explicitly represent uncertainty when it is absent" (p. 4).

**Xu, Subramanian and Karthik, "AI Agent Pull Requests on GitHub: Frequency, Structure, and Merge Conflict Rates", arXiv 2607.04697v2.** Note: agent-pr-merge-conflicts-2607.04697.md, with its PDF.
- **Agent pull requests overlap.** In 40.2% of repositories (1,129 of 2,807), two agent pull requests were open at the same moment, and 79.4% of agent pull requests overlapped another. With 7 days either side, it was 53.4% of repositories and 95.0% of pull requests (pp. 3 to 4).
- **They conflict.** Replaying the merges with `git merge-tree --write-tree`, 19.8% of same-agent pairs conflicted (119 of 601), against 41.7% of cross-agent pairs (48 of 115) (p. 3).
- **What conflicted.** 84.4% of the conflicted files were source code. 26.8% of conflicts were modify/delete and 15.1% add/add (p. 4).

**Ehsani et al., "Where Do AI Coding Agents Fail? An Empirical Study of Failed Agentic Pull Requests in GitHub", arXiv 2601.15195v1 (MSR 2026).** This paper was already in factury; it is used again, and its note gained an "entry 4" section.
- **Merge rates.** 71.48% of 33,596 agent pull requests were merged: Codex 82.59%, Cursor 65.22%, Claude Code 59.04%, Devin 53.76%, Copilot 43.04% (pp. 2 to 3).
- **Closed without review.** 228 of 600 sampled rejections (38%) were closed with "no meaningful human interaction", "often after prolonged inactivity or automated closure" (p. 4). The paper's summary box calls this "a majority"; it is only the largest group.
- **Duplicates.** 142 (23%) duplicated another pull request. The authors ask for agents better able to "identify existing or ongoing work" (p. 4).
- **Counting.** The paper's "not merged" includes pull requests left open (p. 3).

## 3. Open loops, fragmented work and resumption

**Masicampo and Baumeister, "Consider It Done! Plan Making Can Eliminate the Cognitive Effects of Unfulfilled Goals", JPSP 101(4), 2011.** Note: masicampo-baumeister-2011.md. We read APA's Online First PDF from the first author's lab page; pages are that version's 1 to 17.
- **A plan worked like finishing, Study 1.** Intrusive thoughts while reading, on a 7-point scale, were:
  - 3.00 with an unfinished task;
  - 1.77 after making a specific plan;
  - 1.82 with the task done (p. 3).

  Reading comprehension was 6.13, 6.94 and 6.93 (p. 4).
- **Only a plan that was followed, Study 4.** The relief was explained by following through on the plan (Sobel z = 2.28), "only to the extent that it represented a real contribution to later goal pursuit" (pp. 10 to 11).
- **Vague deferral didn't help, Study 5B.** Listing options without committing to one left intrusions at 3.37, against 2.14 with a plan. "Plans must be highly specific" (pp. 12 to 13).
- **A plan didn't ease anxiety, Study 5A.** Anxiety was 4.11 with an unfinished task, 4.06 with a plan and 3.15 with the task done (p. 12).
- **A warning.** A plan "may push a goal out of one's mind" (p. 15).

**Ghibellini and Meier, "Interruption, recall and resumption: a meta-analysis of the Zeigarnik and Ovsiankina effects", Humanities and Social Sciences Communications 12:962, 2025.** Note: zeigarnik-ovsiankina-meta-2025.md, with its PDF. The meta-analysis covers 59 publications (p. 4).
- **Unfinished tasks are not remembered better** (p. 7):
  - the ratio of recalled interrupted to finished tasks was 0.99 over 38 publications;
  - interrupted tasks were 49.16% of recalled tasks;
  - the pooled effect size was dz = 0.15 over 8 publications.
- **People do go back.** Given the chance, people resumed interrupted tasks at a weighted 67.00% rate over 21 publications, "well above the chance rate of 50%" (p. 8). The authors call this rate "indicative" (p. 10).

**Mark, González and Harris, "No Task Left Behind? Examining the Nature of Fragmented Work", CHI 2005.** Note: fragmented-work-2005.md; printed pages 321 to 330.
- **Work is fragmented.** 57.1% of stretches of work ("working spheres") were interrupted, and people stayed 11 min 4 s on average before switching (p. 324).
- **Most interrupted work comes back, slowly.** 77.2% was resumed the same day, after 25 min 26 s with 2.26 other stretches in between (p. 326).
- **Ownership matters.** Work the person was accountable for came back the same day 82.0% of the time; work they only helped with, 43.8% (p. 326).
- **Reminders for brief work.** 90.1% of resumptions were self-initiated. The authors write that "external technological 'reminders' could prove useful when people are interrupted after working only brief periods" (pp. 327 to 328).

**Altmann and Trafton, "Task Interruption: Resumption Lag and the Role of Cues", CogSci 2004.** Note: resumption-lag-cues-2004.md; printed pages 43 to 48.
- **The cost of resuming.** With 96 participants (p. 44), the first action after an interruption took 3.8 s, against 1.9 s between ordinary actions (pp. 43, 46).
- **Cues before the break help, a little.** Keeping the task in view just before the interruption sped resumption at an 8 s lead (F(1,22) = 5.7, p < .03). It had no effect at 2 or 4 s, and across experiments the effect was only marginal (p = .060) (p. 46).

**Trafton, Altmann, Brock and Mintz, "Preparing to resume an interrupted task: effects of prospective goal encoding and retrospective rehearsal", IJHCS 58(5), 2003.** Note: preparing-to-resume-2003.md; printed pages 583 to 603.
- **How people prepare.** Of what people said to prepare before an interruption, 62% named a goal for their return and 79% referred to things visible on screen (p. 593).
- **Rich alerts interrupt.** "The more information-rich the alert becomes, the more like an interruption it becomes" (p. 601).
- **Practice catches up.** The benefit of a warning showed only in the first session (p. 598).

**Parnin and Rugaber, "Resumption strategies for interrupted programming tasks", Software Quality Journal 19(1), 2011.** Note: resumption-strategies-2011.md; printed pages 5 to 34.
- **Data.** 9,899 sessions from 86 programmers, plus a survey of 371 developers at Microsoft and 43 elsewhere (pp. 17 to 18).
- **Resuming is slow.** Only 10% of sessions reached their first edit within a minute; about 30% took more than 30 minutes (p. 19).
- **People keep notes but rarely record subtasks.** 77% keep notes on task status. In Eclipse usage data, 10,311 users viewed a task list but only 11 created a subtask (p. 24).
- **Reminders left on purpose.** Programmers leave compile errors as reminders, in an estimated 43% of resumptions (p. 22): "The compiler error prevents me from forgetting to finish" (p. 23).
- **What they want.** On a 5-point scale, an instant diff (3.9) and a change summary (3.4) were the most wanted tools, and prospective reminders the least (2.7) (p. 29).

**Iqbal and Horvitz, "Disruption and Recovery of Computing Tasks: Field Study, Analysis, and Directions", CHI 2007.** Note: disruption-recovery-2007.md. The copy has no printed page numbers, so pages are the PDF's 1 to 10.
- **Data.** 27 people over 2,267 hours (p. 4).
- **Alerts lead to long diversions.** After switching away for an alert, people took 9 min 33 s (email) or 8 min (instant message) to return to a suspended task (p. 5), and then another 10 min 58 s to 16 min 33 s to resume it (p. 7). 27% of suspensions lasted more than 2 hours (p. 9).
- **What stays visible comes back sooner.** Windows less than 25% visible were returned to significantly later than windows more than 75% visible (p. 6).
- **Their design direction.** "Reminder icons of suspended applications or tasks in a visible area that can be scanned", which must not cause "further disruptions" (p. 9).

## 4. Notifications, reminders and deferral

**Iqbal and Horvitz, "Notifications and Awareness: A Field Study of Alert Usage and Preferences", CSCW 2010.** Note: notifications-awareness-2010.md; pages are the authors' copy's 1 to 4.
- **Notifications mostly inform.** 20 users got about 3 notifications an hour. 16 of them switched to email on only 26.2% of notifications. Visits prompted by a notification lasted 74.9 s, against 133.9 s for visits people started themselves (p. 2).
- **Turning them off split people.** Average visits were unchanged (19.3 against 21.9 an hour). But 12 users visited 40.7% less, and 8 visited 130.6% more, checking on their own (p. 3).
- **People wanted them back.** 17 of 18 turned notifications back on, and they asked to filter by sender and to "watch" a thread (pp. 3 to 4).

**Ancker et al., "Effects of workload, work complexity, and repeated alerts on alert fatigue in a clinical decision support system", BMC Medical Informatics and Decision Making 17:36, 2017.** Note: alert-fatigue-2017.md, with its PDF.
- **Repeats are common.** 112 clinicians received 1,266,325 reminders and 326,203 drug alerts. A median 26.2% of reminders and 31.8% of drug alerts repeated one for the same patient that year (p. 4).
- **More reminders, fewer accepted.** Each extra reminder per encounter cut acceptance by 30% (IRR 0.70). Each 5 more percentage points of repeats cut it by 10% (0.90). Workload had no effect (pp. 5 to 6).
- **The first answer sticks.** After a first override, 87.9% of repeats were overridden too, against 51.9% after a first acceptance. For drug alerts it was 99.9% against 58.4% (p. 6).
- **New alerts didn't wear out.** Only 1 of 6 newly deployed reminders declined over time, and that one was seasonal (pp. 3, 6).

**Fitz, Kushlev, Jagannathan, Lewis, Paliwal and Ariely, "Batching smartphone notifications can improve well-being", Computers in Human Behavior 101, 2019.** Note: batching-notifications-2019.md; printed pages.
- **Three batches a day helped.** In a randomized trial with 237 people over two weeks, batches at 9am, 3pm and 9pm, compared with the usual stream, gave fewer unlocks (d −0.60), more sense of control (0.58), less inattention (−0.65), lower stress (−0.56) and higher productivity (0.58) (p. 89, Table 2; p. 90).
- **Hourly batches did almost nothing.** They differed from the usual stream only in feeling less interrupted (p. 88).
- **No notifications at all backfired.** People had more anxiety (0.56) and more fear of missing out. The authors blame the loss of control (pp. 89, 91).
- **Batching has its own cost.** It raised the fear of missing notifications (0.68) (p. 90).
- **Text and table disagree.** The abstract and text contradict Table 2 on stress and productivity; the note follows the table (pp. 84, 89, 91).

**Sarrafzadeh, Hassan Awadallah, Lin, Lee, Shokouhi and Dumais, "Characterizing and Predicting Email Deferral Behavior", arXiv 1901.04375v1 (WSDM 2019).** Note: email-deferral-1901.04375.md.
- **Deferral is common.** 16% of active users defer at least one message per weekday, and 3% of all messages are deferred (p. 4). 26% of replies and forwards happen later, not right away (p. 1).
- **Marking for later is a weak promise.** Of messages marked unread or flagged and not answered in that session, only about 14% got a reply or forward later. The mark predicted a return with precision 0.14: "users often do not go back to messages they explicitly mark" (pp. 6 to 7).
- **People want snooze and fear forgetting.** They asked for email "snoozed out of sight and resurfaced later", feared forgetting, and saw reminders as the best way back (p. 8). The paper does not measure what reminders do.
- **The inbox as a to-do list.** Zero-inbox users keep pending email in view as their list (p. 3).

## 5. Read but not filed, and not verified

- **"AIDev: Studying AI Coding Agents on GitHub", arXiv 2602.09185v1.** Read but not filed: it describes the dataset (932,791 pull requests) and reports no outcomes.
- **Minh et al., arXiv 2601.00753 (MSR 2026).** Read but not filed. It defines "ghosting" as an agent going quiet for more than 14 days after review feedback, but gives two different rates, 3.8% (pp. 2 to 3) and 10% (p. 3).
- **AgenticFlict, arXiv 2604.03551.** Xu et al. cite it for 27.67% of agent pull requests conflicting with their base branch. We didn't read it, so the figure is not verified.
- **Smit 2016, J. Occupational and Organizational Psychology, a field test of plan-making for unfinished work.** No open copy was found; not verified.
- **Shan et al., "Using nudges to accelerate code reviews at scale", ESEC/FSE 2022 (Meta).** No readable copy was found. A search snippet's figure is not relied on.

**Claims the PDFs correct.** These are recorded in each note's Caveats:
- **Nudge.** The abstract's "60% for 8,500 pull requests" mixes arms: the 60.62% applies to the 4,383 full-service pull requests. The trial is said to have run nine months on some pages and 18 on others.
- **Li et al.** The text's "two-thirds simply closed" doesn't match Table 5, which gives 60.2% (66.7% is for assigning a successor).
- **Khatoonabadi et al.** The often-quoted "8% of pull requests are wasted" comes from an industry blog the paper cites, not from its own data.
- **Masicampo and Baumeister.** The popular claim that the plan needn't be carried out is contradicted by their Study 4.
- **Ehsani et al.** "A majority" is 38%.
- **Fitz et al.** The abstract's "lower productivity" and "greater stress" contradict Table 2.
- **Iqbal and Horvitz 2007.** The 27% is a share of alerts on p. 7 and of suspensions on p. 9.
- **AIDev.** Finding 2's 64%, 49% and 35% differ from Table 5.

## What this means for the design

### Where the evidence supports the proposal as written

**D-THR-5 and R-THR-3: close only on evidence, and record every close.** This is the strongest-supported decision.
- After stale-bot adoption, projects had 14% fewer active contributors each month and merged 24% fewer pull requests a year later (stale-bot, p. 11).
- Integrators call closing on inactivity unsafe, since authors return and a wrong close demotivates them (Li, p. 9). A maintainer says closer-bots "make it worse" (wasted contributions, p. 22).
- On the agent side, closes rarely say why:
  - 33.1% of rejections had no observable rationale (Peralta, p. 3);
  - 64.1% of rejected Claude Code pull requests closed with no comment (Watanabe, p. 11);
  - 38% of failed agent pull requests closed with no meaningful human interaction (Ehsani, p. 4);
  - 9.2% of closes were automated closes for inactivity (Alam, p. 4).
- So "gone unmerged" for the person to confirm is right. The close record should allow "unknown" as its evidence and name who closed it: the person, a bot or someone else. Peralta asks for exactly this: "represent uncertainty when it is absent" (p. 4).

**R-THR-7, D-THR-10 and Q-THR-5: the Harness files threads itself.**
- People abandon silently:
  - more than 65% of contributors "just left" (Li, p. 11);
  - "in most cases ... without any explanation" (wasted contributions, p. 16).
- People rarely record subtasks: 10,311 users viewed a task list, and 11 created a subtask (Parnin, p. 24).
- Memory won't bring work back by itself: unfinished tasks are not recalled better (ratio 0.99, dz = 0.15; Ghibellini, p. 7).

**R-THR-2, D-THR-3 and Q-THR-1: open pull requests and approved-but-unmerged work count as unmerged work.**
- Many agent pull requests sit open:
  - by our arithmetic on AIDev's Table 5, 29.7% for Copilot and 27.1% for Cursor (p. 12);
  - 8.9% of agent fix pull requests, and 21.8% of Copilot's (Alam, p. 3).
- Done work waits to be merged:
  - "approved but never merged" is 6.5% of abandonment reasons (wasted contributions, p. 17);
  - "final approval pending" is 14.39% of code-level stall reasons (Rahman, p. 12).
- Scanning pull requests through `gh` is therefore needed, not optional.

**D-THR-6, Q-THR-6 and Q-THR-7: a quiet, always-visible indicator, shown at zero and kept apart from Needs you.**
- Visible work comes back sooner (Iqbal 2007, p. 6). The authors' own direction is reminders "in a visible area that can be scanned", without "further disruptions" (p. 9).
- Taking signals away without control backfires:
  - no notifications raised anxiety (d 0.56; Fitz, pp. 89, 91);
  - with notifications off, 8 of 20 people checked 130.6% more often on their own (Iqbal 2010, p. 3).

  An always-present count answers "is anything left?" without checking.
- Keep the indicator a bare count, since "the more information-rich the alert becomes, the more like an interruption it becomes" (Trafton, p. 601).
- Two signals fit how people use alerts: mostly for awareness, while action-now signals pull them away (Iqbal 2010, p. 2; Iqbal 2007, p. 5).
- Mark et al. back an external reminder especially for work the person didn't own or spent little time on. Accountable work came back the same day 82.0% of the time, work they only helped with 43.8% (p. 326). Agent-made work is likely the second kind (this is our inference).

**D-THR-9 and Q-THR-4: Drop archives before deleting, and can be undone.**
- Abandoned work is often picked up: 66.7% of integrators assign a successor, 42.3% see volunteers take it on, and 84.6% of contributors would, depending on the case (Li, pp. 9 to 10).
- Any close needs "a clear path for reactivation" (Rahman, p. 21).

**D-THR-11: the folder line, and open threads in the agent's context.**
- Duplicate or already-done work is a leading reason agent pull requests die: 23% (Ehsani, p. 4), 22.1% (Alam, pp. 3 to 4) and 12.0% (Watanabe, p. 11). Telling the agent what is already open targets this.
- Resumption is slow without cues: only 10% of sessions reached an edit within a minute (Parnin, p. 19).
- People usually go back when given the chance: 67.00% (Ghibellini, p. 8).

**D-THR-15 and R-THR-8: the bench.**
- Count still-open and closed-unmerged separately, since studies that pool them blur two outcomes. Ehsani's "not merged" includes pull requests left open (p. 3), and Watanabe excluded 54 still-open pull requests as survival bias (pp. 5, 21).
- Report per model and harness, since agents differ widely. Human help was needed for 59.2% of Copilot's merged pull requests, against 1 of 167 of Codex's (Peralta, p. 4).
- None of these studies measures how long pull requests stay open over time, so the bench's open-duration measure is new data.

### Where the evidence argues for changing a proposed decision

1. **Q-THR-2 (only Finish and Drop, no snooze): consider a third choice, "Later".** It would record a specific time and the next step, keep the thread counted and in view, marked as planned, and bring it back at that time. *Decider: owner.*
   - **For it:**
     - A specific plan removed intrusive thoughts as fully as finishing: 1.77 against 1.82 for done and 3.00 for unfinished. It also restored task performance (Masicampo and Baumeister, pp. 3 to 4).
   - **What limits it:**
     - Vague deferral did not help: 3.37 against 2.14 (pp. 12 to 13).
     - The relief rested on following through (pp. 10 to 11).
     - A plan did not ease anxiety; only finishing did: 4.11, 4.06 and 3.15 (p. 12).
     - Plans can "push a goal out of one's mind" (p. 15).
     - Marking for later is a weak promise: only about 14% of messages marked for later got a later reply (Sarrafzadeh, pp. 6 to 7).
     - About one interrupted task in three isn't resumed even when it can be (Ghibellini, p. 8).
   - **So:** a snooze that hides a thread is not supported, and the proposal is right to refuse it. "Later, at <time>: <next step>", kept visible and resurfaced, is supported. Finish should stay the recommended first choice.

2. **D-THR-1 and D-THR-12 (age and amber): record what each thread waits on, and count the amber age from the last activity, only while the thread waits on the person.** The thread could wait on the person, the agent, a reviewer, CI or upstream. The thread stays counted and visible either way.
   - "Time-based stale detection is insufficient" (Rahman, p. 21).
   - More stalls wait on the reviewer (32.86%) than on the author (20.27%) (Rahman, p. 15).
   - Projects exempt "on hold", "needs review" and "waiting for CLA pass" from staling (Wessel 2019, p. 3).
   - 86 of 119 negative reactions to Nudge came from ignoring recent activity (p. 13).

3. **D-THR-12 and Q-THR-8 (reminders): keep "none beyond the indicator" by default, but say what the opt-in digest is and what any future reminder must obey.** Reminders do work when well aimed, which is more than the spec's framing allows.
   - **The evidence:**
     - Nudge's randomized trial: one targeted reminder per overdue pull request cut average lifetime from 197.2 h to 77.7 h (−60.62%) (p. 23). Reminders that ignored context were judged negative 53% of the time (p. 24).
     - Each extra repeat reminder cut acceptance by 30%, and the first decision stuck (Ancker, pp. 5 to 6).
     - Three predictable batches a day helped, while hourly batches did nothing (Fitz, pp. 88 to 90).
     - Alerts set off diversions of 8 to 10 minutes, and 27% of suspensions lasted over 2 hours (Iqbal 2007, pp. 5, 9).
     - Programmers ranked prospective reminders last of the tools offered (2.7 of 5; Parnin, p. 29).
   - **Rules for the digest:**
     - opt-in;
     - sent at a set time;
     - lists only what changed since the last one (new threads, threads that just turned amber), never the same backlog again.
   - **Rules for any per-thread reminder** (for example, for a pull request waiting on someone else):
     - one per thread;
     - none if there was activity in the last 24 h;
     - sent to whoever must act;
     - for failing CI, a diagnosis rather than a reminder (Rahman, p. 20).
   - **Limits:** no study tests a weekly cadence, and Nudge's setting, team pull requests with someone waiting, isn't the person's own leftovers.

4. **D-THR-8 and Q-THR-3 (Finish and Finish all): within one repo, merge one thread at a time and re-run the checks after each; the batch preview runs a conflict check; Finish first updates a drifted branch.** Independent repos still run in parallel, as proposed. The preview's conflict check is `git merge-tree --write-tree` against the current default branch, before the single approval. Finish brings a drifted branch up to date with the default branch and re-runs the checks before it merges.
   - 19.8% of same-agent pull request pairs that were open together conflicted, and 41.7% across agents (Xu, p. 3).
   - Valid pull requests "become unmergeable as the target branch evolves" (Watanabe, p. 18).
   - Merge issues are 14.1% of abandonment reasons, from reviews long enough to leave the work outdated (wasted contributions, pp. 17 to 18). The rebase-and-update process was blamed by 13.4% (Li, p. 7).
   - A pull request that Finish opens may still need a review loop: 15.4% of merged agent pull requests needed reviewer feedback or commits (Peralta, pp. 3 to 4). It stays unmerged work until it is merged.

5. **D-THR-11 and D-THR-7 (a folder's first scan): when the scan finds an old backlog, show one line and one group in the review, with group Drop (archived first); never a message per thread.**
   - Stale bot's install comments on every inactive pull request, "a lot of noise for everyone who is watching" (Wessel 2021, p. 12).
   - Noise was the central complaint of 12 of 21 interviewees (p. 7).
   - One project lowered its threshold step by step "to avoid overloading the project" (Wessel 2019, p. 4).
   - DefinitelyTyped declared "bankruptcy" on its backlog (stale-bot, p. 2).
   - **A suggestion that widens Q-THR-1** (owner's call): at session start, also show the repo's open pull requests that target the same issue, not only the person's own threads, since duplicates are a leading reason agent pull requests die (Ehsani 23%, Alam 22.1%, Watanabe 12.0%).

6. **D-THR-10 ("Left open"): write each item as a concrete next step, and lead work threads with the diff and a change summary.**
   - People who prepared well named a goal for their return (62%) and pointed at visible things (79%) (Trafton, p. 593).
   - Programmers rate an instant diff (3.9) and a change summary (3.4) highest (Parnin, p. 29).
   - The end of a run is when the cues are at hand (Altmann and Trafton, p. 46).

7. **The 7-day amber: no study supports any particular threshold.** The proposal's 7 days is defensible for a colour that closes nothing, and the bench can measure it.
   - Practice varies widely:
     - stale bot's defaults are 60 days to stale and 7 to close, and pull requests are set to stale at a median of 14 days (Wessel 2019, p. 2);
     - in 20 projects, thresholds ran from 14 to 270 days to stale (stale-bot, p. 8);
     - one bot pings code owners after a week (wasted contributions, p. 20).
   - The age counted should be time waiting on the person (item 2).

**Nothing found bears on** Q-THR-9 (detecting prose questions in lean mode), D-THR-13 (programs) or D-THR-14 (privacy).

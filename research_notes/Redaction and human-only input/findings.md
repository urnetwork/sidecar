# Research for DESIGN-SECOND-PASS.md entry 6: redaction (CO-74) and human-only input (CO-76)

Written 2026-12-07 for the drafter of DESIGN-SECOND-PASS.md's entry 6, against its brief (R-SCRUB-1 to 10, D-SCRUB-1 to 13, Q-SCRUB-1 to 10; R-HUMAN-1 to 4, D-HUMAN-1 to 8, Q-HUMAN-1 to 4).

**How it was checked.** Every paper below was read in its own PDF and its numbers checked page by page (`numcheck.py` on each note: only metadata misses). Each paper relied on is filed in factury's research/papers/, with a row in its README index. Docs, source code, issues and vendor pages were fetched raw with curl and every quote relied on was found in the raw text; each gives its URL and the date read. Longer quotes, line numbers and commits are in the research's five evidence files, kept with it and not copied here: secret scanners (F1), harnesses (F2), terminals and hashing (F3), papers on secrets through AI (F4) and human-only input (F5). Arithmetic we did ourselves is marked "our arithmetic". Anything not verified is listed at the end and is not relied on.


## In short

- **The spec's core holds.**
  - Scrub before asking, because leaks are found in seconds and stdout is how most tokens reach a model.
  - Show models a marker, which is now common practice.
  - Keep the caveat that redaction can't reach a provider's logs, and say "Rotate it": every major API keeps inputs by default for 30 to 55 days, longer for legal or abuse reasons, and a court order once held OpenAI's API content until 26 September 2025.
  - Use a keyed HMAC per person, which is NIST's keyed hash and stronger than every "remember by hash" precedent.
- **Changes the evidence argues for:**
  - **D-SCRUB-5:** fill a value only into calls to the service it belongs to, or the fill becomes an exfiltration path (8.2.1). Also cover side paths and streamed tails, and say plainly that a hijacked shell is out of its reach (8.2.2). For attached harnesses that call their provider directly, the token has usually already left before ingest (8.2.3).
  - **Q-SCRUB-8 and D-SCRUB-1:** match encoded forms in detection too, not only in `redact`, and more of them (8.2.4). Add signed URLs, query secrets, cookies, secret-named environment values, key pairs and offline checksums (8.2.5).
  - **D-SCRUB-3 and Q-SCRUB-7:** batch a run's new findings into one card with context, recommend by tier, and keep IDs and placeholders out of the asks (8.2.6). Record Keep as "kept by you", not as proof (8.2.7).
  - **D-SCRUB-2 and Q-SCRUB-6:** use full HMACs in the index; show the last 4 characters only for long tokens; key or recompute RECORD.md's pre-redaction file hashes; plan key epochs (8.2.8).
  - **D-SCRUB-6:** drop provider-encrypted reasoning blocks from calls that carried the value, keep any model out of the scrub path, and walk denied calls (8.2.9).
  - **Q-SCRUB-10 and D-SCRUB-13:** don't clear the scrollback without asking. Users objected, ESC[3J wipes everything, iTerm2 asks and screen ignores it. Prefer the alternate screen, or ask first (8.2.12).
  - **D-HUMAN-3:** an environment variable is readable by the agent's own same-user processes. D-HUMAN-4's "caveat never needed" is too strong. Q-HUMAN-3 should limit the destination shown, not require a TEE. D-HUMAN-1's `{{ }}` collides with template languages (9.2).
- **Apple has no feature called "human only".** The closest match to the owner's idea is the macOS Security Agent: a separate process, the person physically present, and the requester never sees the credentials (9.1).

---

## 1. Papers on secret leakage and detection (filed: research/papers/)

**1.1 Meli, McNiece and Reaves, "How Bad Can It Git? Characterizing Secret Leakage in Public GitHub Repositories", NDSS 2019** (meli-github-secrets-2019.md; https://dx.doi.org/10.14722/ndss.2019.23418; PDF pages; link only).
- Six months of GitHub's search API (31 Oct 2017 to 20 Apr 2018) plus a BigQuery snapshot of 13% of open-source repositories; 15 API key types and 4 private key types with distinct structures (pp. 1, 3 to 5). Passwords were left out because "they can be virtually any string" (p. 2).
- Distinct formats are precise: the regexes alone had 99.29% precision (search) and 98.93% (BigQuery) (p. 10).
- 201,642 unique secrets (575,456 occurrences) (p. 7); a median of 4,258 candidate secrets a day, 1,793 unique (p. 6); an estimated 89.10% sensitive from a 240-sample review (p. 7).
- Found in seconds: median 20 s from push to search result, 0.5 s to over 4 min (p. 9).
- Rarely removed: about 6% within an hour, over 12% within a day, 19% after 16 days, so 81% never; no repository that removed one rewrote its history (p. 8). Rewritten history was still retrievable by commit SHA through the Events API, even after `git filter-branch` and BFG: "difficult to mitigate short of deleting a repository or reissuing credentials" (pp. 12 to 13).
- Pairs leak together: every two-part secret in the search set had at least an 80% chance of its other half within 5 lines; about 90% for Google OAuth IDs (p. 8).
- TruffleHog's 2018 algorithm found only 25.236% (search) and 29.39% (BigQuery) of these secrets (p. 12).

**1.2 Basak, Neil, Reaves and Williams, "SecretBench: A Dataset of Software Secrets", MSR 2023 data showcase** (secretbench-2303.06729.md; arXiv 2303.06729v1; link only).
- 97,479 candidates (27,336 unique) from 818 repositories, found by TruffleHog and Gitleaks with 761 regexes; 15,084 true (4,014 unique); two raters, kappa 0.86 (pp. 1 to 3).
- True of total by kind (p. 4, Table II): private keys 5,789 of 8,584; API keys and secrets 4,529 of 5,162; authentication keys and tokens 3,569 of 5,833; generic secrets 334 of 439; passwords 150 of 705; usernames 27 of 96; **database and server URLs 162 of 9,970**; "Other" 524 of 66,690.
- Committers agreed with the labels: 44 of 56 who answered (78.6%) (p. 3).
- The data holds live secrets and is shared only under a data protection agreement (pp. 3 to 4).

**1.3 Basak, Cox, Reaves and Williams, "A Comparative Study of Software Secrets Reporting by Secret Detection Tools", ESEM 2023** (secret-detection-tools-2307.00714.md; arXiv 2307.00714v1; link only).
- Nine tools on SecretBench. Precision (alerts, true positives): GitHub's scanner 75% (1,721; 1,292), Gitleaks 46% (45,932; 21,047), Commercial X 25%, ggshield 19%, TruffleHog 6% (90,982; 5,426), git-secrets 5%, Repo-supervisor 2%, Whispers 1%, SpectralOps 1% (1,547,994 alerts); five of nine under 7% (p. 6, Table III). Recall anywhere in the repository: Gitleaks 88%, SpectralOps 67%, TruffleHog 52%, GitHub's scanner 36% (Table III; the text says 6%, see the note's caveats).
- False positives come from generic patterns ("testkey", "testpassword", "pwd", the dummy "sk_live_111111111111", a bare PEM header) and from entropy ("ThisIsAReallyLongString" scores 4.11, a real-looking string 4.08; commit IDs flagged) (pp. 7 to 8). SecretBench's "Other" category (random strings, commit IDs) is 99.29% false (p. 2).
- Misses come from faulty patterns, skipped file types and stale rules (p. 8).
- Verifying with the provider lifted TruffleHog from 6% (almost 100,000 alerts) to 90% (611), still 10% false (p. 9).
- detect-secrets was excluded because it reports no plaintext secrets (p. 2).
- Quoting Chess and McGraw: "a high percentage of false positives may lead to 100 percent false negatives because people stop using the tool" (p. 1).

**1.4 Saha, Denning, Srikumar and Kasera, "Secrets in Source Code: Reducing False Positives Using Machine Learning", COMSNETS 2020** (saha-secret-false-positives-2020.md; doi 10.1109/COMSNETS48256.2020.9027350; printed pages 168 to 175; © IEEE, link only).
- About 15% of candidates were real (365 of 2,465) (p. 172). A voting classifier reached 84% precision and 89% recall (p. 173); without passwords, 88% and 100% (p. 173).
- At threshold 0.4: precision 59%, recall 97%; all 10 misses were generic passwords such as "s3cr3t" (p. 174).
- Errors: a `{{…}}` template placeholder and AWS's documented example key AKIAIOSFODNN7EXAMPLE taken for secrets; real low-entropy passwords ("pencil", "root") taken for false positives (p. 174).

**1.5 Rahman, Imtiaz, Storey and Williams, "Why secret detection tools are not enough: It's not just about false positives - An industrial case study", Empirical Software Engineering 27:59, March 2022** (rahman-secret-alerts-2022.md; doi 10.1007/s10664-021-10109-y; read in NSF PAR's copy; link only).
- One company's push-blocking scanner over a year (43M commits, 18M pushes, 98M files) (p. 10): developers removed the secret 26.2%, abandoned 22.4%, bypassed once 44.2% and permanently 7.2%: 51.4% of warned pushes went through (p. 11, Table 2).
- Removal took 6.6 pushes on average, a one-time bypass 2.6, a permanent bypass 0.6 (p. 10). 85% of bypasses came from 20% of the warned developers (p. 14).
- Of 113 surveyed, about 50% called the warning a false positive; 14% said it was a real credential they would not remove (pp. 14 to 15). False positives were test dummies (28%), placeholders such as a connection-string template (22%), non-secrets such as GUIDs (22%), names of key-vault entries (8%) (p. 17).
- Seven of eight feature requests asked for the suppression the tool already had (p. 21). The scanner asks only about secrets a push newly introduces (p. 6).

**1.6 Rahman, Ahmed, Wahab, Sohan and Shahriyar, "Secret Breach Detection in Source Code with Large Language Models", ESEM 2025** (llm-secret-detection-2504.18784.md; arXiv 2504.18784v2; link only).
- Regex candidates plus a 200-character context window, classified by a model (pp. 3 to 4). A QLoRA-fine-tuned LLaMA-3.1-8B: precision 0.9861, recall 0.9853, F1 0.9852 on 1,500 secrets and 1,500 non-secrets; 4 false positives, 37 misses (p. 7). The same small models untuned: F1 0.33 to 0.52 zero-shot (p. 7). GPT-4o few-shot: precision 0.9329, recall 0.9465 (p. 6).
- Balanced test sets; SecretBench's real ratio is 15,084 in 97,479 (p. 3).

## 2. Papers on secrets through AI assistants and agents (filed by F4)

**2.1 Panfilov et al., "Stealing Reasoning Traces from Proprietary LLM APIs", arXiv 2608.09867v1, August 2026** (stealing-reasoning-traces-2608.09867.md; CC BY, copy kept).
- Providers return hidden reasoning as encrypted blocks the client stores and sends back (`signature`, `thinkingSignature`); the authors got a sibling model to transcribe them (pp. 1 to 2, 4).
- 6,708 publicly shared agent sessions: 4.9% (328) leaked at least one real secret; genuine sessions gave 62 API keys, 33 passwords, 24 access tokens, 7 private keys (pp. 8 to 9).
- Plaintext sanitizers "will miss reasoning hidden in encrypted blocks" (p. 8): the 62 API keys would have stayed exposed in the blocks even if every visible trace had been cleaned (pp. 9, 62).
- Asking the agent to clean up made it restate the secrets in its hidden reasoning (p. 9).
- An LLM first pass flagged 966 API-key items; 90 were genuine (p. 62).
- Tested July 2026; after disclosure the attacks stopped working (p. 10).

**2.2 Chen et al., "How Your Credentials Are Leaked by LLM Agent Skills: An Empirical Study", arXiv 2604.03070v2, ASE 2026** (skill-credential-leakage-2604.03070.md; CC BY, copy kept).
- 520 of 17,022 sampled skills (3.1%) leak credentials (pp. 2, 6). Printed output is 73.5% of the vulnerability issues (1,007 of 1,371), "because agent frameworks capture stdout into the LLM context window" (p. 2); at runtime, stdout leaked credentials in 394 skills (75.8%) (p. 9).
- Recommendation: "extract recognized credential patterns from the stdout stream before it enters the LLM's conversational memory" (p. 10).
- Base64 obfuscation: 116 of 337 malicious issues (p. 8). Keys removed upstream in 107 repositories stayed in more than 50 forks (p. 9).

**2.3 Kenney et al., "API Secrets Should Never Become Tokens in the LLM's Vocabulary …", arXiv 2609.33371v1, September 2026** (vault-mediated-credentials-2609.33371.md; link only).
- A trusted boundary adds the credential to requests for the connector's declared origin only ("origin binding", P2, p. 3); 16 of 16 probes passed, echo services saw no credential (p. 4).
- Their redaction list includes signed URLs, query-string secrets and cookies (pp. 4 to 5). "Necessary rather than sufficient" (p. 1); a vendor testing its own product, "not a certification" (pp. 1, 5).

**2.4 Nakibly and Babo, "Who Is Prompt-Injecting Coding Agents? …", arXiv 2611.28763v1, November 2026** (prompt-injecting-coding-agents-2611.28763.md; CC BY, copy kept).
- 43 real attacks in about 145 million GitHub items; 19 of them (44%) try to steal the agent's secrets (p. 9). One has the agent base64-encode the token, "a transformation that also defeats GitHub's automatic masking of secrets in logs" (p. 2).
- Replayed on five models, four never complied; one complied with 8 of 43 (19%), 4 of them secret thefts (pp. 15 to 16).

**2.5 Huang et al., "Your Code Secret Belongs to Me: Neural Code Completion Tools Can Memorize Hard-Coded Credentials", FSE 2024** (credential-memorization-2309.07639.md; CC BY-NC-ND, link only).
- All six tools emitted memorized secrets; Copilot gave 2,702 plausible secrets in 8,127 suggestions, 200 found word for word on GitHub (pp. 12, 14).
- Cleaning training data "cannot make an existing NCCT secret-free"; it needs retraining (p. 18).
- Vendor-prefix regexes averaged 0.992 precision; an entropy floor of 2.34 bits per character dropped junk (pp. 16 to 17).

**2.6 Khanmohammadi et al., "WildCode Revisited …", arXiv 2512.04259v2** (wildcode-2512.04259.md; CC0, copy kept).
- In WildChat's real ChatGPT conversations (described as anonymized), 1,380 matched the secret regexes, 209 survived a placeholder classifier, 111 held real API secrets, 34 distinct keys supplied by users (pp. 17 to 19); "some API keys are still in use" (p. 19).

**2.7 Debenedetti et al., "Defeating Prompt Injections by Design" (CaMeL), arXiv 2503.18813v2** (camel-2503.18813.md, extended for entry 6).
- The planner "can only see the code it generated and not the variable's content" (p. 7), so its provider "never sees the tool outputs" (p. 8). Every tool call is checked against each value's capabilities, its sources and allowed readers; a value can be "not-processable by any tool other than specific trusted ones" (pp. 8 to 9).

## 3. Practice: secret scanners (F1, read 2026-12-07; details in F1's evidence file)

- **detect-secrets (Yelp)** is the closest "remember by hash" precedent, and it is unkeyed: `hashlib.sha1(secret.encode('utf-8')).hexdigest()` (potential_secret.py L70 to 72, commit 5e141933). A maintainer gives the reason (issue #175, 2019-05-15): not to "create a file with all secrets from a repository extracted". A remembered finding is keyed on file, hash and type, so a decision covers one file, not the value (L54). Audit asks "Should this string be committed to the repository?" and stores `is_secret`; scans with a baseline report only new findings (pre_commit_hook.py L32 to 34). Verification is a network call, on by default.
- **GitHub push protection** blocks first, then lets the person bypass with a reason: "It's used in tests" and "It's a false positive" close the alert, "I'll fix it later" leaves it open; the push must be retried "within three hours"; delegated-bypass requests "expire after 7 days", and an approval covers "any future commits that contain the same secret". It blocks only on patterns it "can identify with confidence. This avoids push protection blocking commits unnecessarily when a result may be a false positive". Precision ratings: Basic and Bearer headers "Medium", connection strings and private keys "High". Base64-encoded secrets are "push protected by default" (changelog 2025-11-04). AI password detection "may generate more false positives than partner pattern detection". No published aggregate bypass or false-positive rate was found.
- **GitHub's token formats** (blog, 2021-04-05): prefixes such as `ghp_`, with `_` chosen because it "is not a Base64 character"; "A checksum virtually eliminates false positives for secret scanning offline": a 32-bit CRC32 in the last 6 characters.
- **GitGuardian HasMySecretLeaked** hashes with scrypt (N=2048, r=8, p=1) and a public pepper, sends a 5-hex prefix, and gets back answers encrypted under the full hash (ggshield crypto.py, client.py; blog 2023-10-17). Why a slow hash: "Passwords don't follow a random distribution": an unkeyed hash of a low-entropy value can be guessed. ggshield's own ignore list stores unsalted SHA-256 of the match and applies it value-wide (filter.py L50 to 60).
- **gitleaks** (222 default rules, 130 with per-rule entropy; generic-api-key at entropy 3.5 with 1,446 stopwords) decodes base64 (since v8.20.0, 2024-10-03), percent and hex (v8.26.0), unicode (v8.27.0), recursively, depth 5 by default since v8.30.0 (cmd/root.go L91; the README still says 0). `.gitleaksignore` ignores one location (`commit:file:rule:line`), not a value. It has curl `-u` and auth-header rules but no general rule for credentials in URLs or connection strings.
- **TruffleHog** decodes UTF-8, base64, UTF-16, escaped unicode and HTML by default, and verifies candidates live against their issuers' APIs.
- **YARA** matches a string inside base64 at any offset by searching its "three base64 permutations", and warns that stripped edges make short strings ambiguous.
- **GitHub, "Removing sensitive data from a repository"** (docs, read 2026-12-07, https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository): "If the sensitive data is a secret, such as a password, token, or credential, first revoke or rotate the secret. Once the secret has been revoked or rotated and can no longer be used for access, you generally don't need to rewrite repository history." Rewritten commits "may still be accessible elsewhere: In any clones or forks of your repository; Directly via their commit hashes in cached views on GitHub; Through any pull requests that reference them", and "You cannot remove sensitive data from other users' clones of your repository".
- **GitGuardian "State of Secrets Sprawl"** (vendor landing pages; methods not given; full PDFs gated): 2024: "More than 90% of the secrets remain valid 5 days after being leaked", "Only 2.6% of the leaks were revoked within 1 hour of notification", and "erasing leaky commits or repositories instead of revoking are creating a major security risk". 2025: "58% of all detected leaks are Generic credentials"; repositories using Copilot leaked at 6.4%, against at least 4.61% of all public repositories. 2026 (press release 2026-03-17): "Claude Code-assisted commits leaked secrets at ~3.2%, 2× the baseline", and "24,008 unique secrets exposed in MCP configuration files". Vendor figures, not peer reviewed.

## 4. Practice: agent tools, harnesses and providers (F2, read 2026-12-07; details in F2's evidence file)

**4.1 The model sees a name, and the value is filled in at execution: common practice.**
- browser-use: "The model is told only the secret names"; values are typed by `type_secret('password')`, can be scoped to a site, and are redacted in their "JSON-, `repr()`- and HTML-escaped, lower- and upper-case, reversed, base64 (also inside a longer base64 string, such as a Basic auth header), hex and URL-encoded" forms; "Values under 4 characters ... are redacted only where they stand alone". Its stated limits: screenshots aren't redacted, and model-written code can read the values ("This is not a sandbox").
- Stagehand: variables are "not shared with LLM providers", except that Browserbase's server-side cache receives the values ("Set `cache: false` on calls that carry credentials").
- OpenHands' SDK injects secrets as environment variables and masks every registered value as `<secret-hidden>`, longest first; for streams it holds back "the longest registered value minus one character", since a per-chunk masker can't see a value split across chunks. Its `request_secret` tool shows the person a card, and "The value never reaches the agent's events."
- 1Password `op run` fills `op://` references into a subprocess's environment and masks printed secrets by default.
- Codex cloud: "secrets are removed before the agent phase starts". Grok Build (formerly Cursor) Runtime Secrets are redacted from tool results, the transcript and commits, but stay visible in the person's terminal. Copilot cloud agent masks secret values in session logs.
- Codex CLI passes secret-named environment variables to commands by default (`ignore_default_excludes` defaults to true); its regex redactor (`sk-…`, `AKIA…`, `Bearer …`, key/token/secret/password assignments) is used on the way into memories, not by the session recorder (source read at named commits).

**4.2 Asking the model to redact fails.** Gemini CLI's maintainers (issue #26525, 2026-05-05): "The extraction prompt instructs the model to redact secrets, but that happens after content is already in model context." Claude Code issues #44868 and #95680 report the same for written rules ("Guidance ("never print secrets") is advisory and demonstrably loses").

**4.3 Harnesses keep many plaintext copies, and some upload them.**
- Claude Code docs: transcripts "in plaintext under `~/.claude/projects/` for 30 days by default" (`cleanupPeriodDays`), "not encrypted at rest. ... If a tool reads a `.env` file or a command prints a credential, that value is written to `projects/<project>/<session>.jsonl`". More copies: superseded and orphaned transcripts, subagents, tool-result spill files, file-history snapshots, the paste cache, debug logs, `history.jsonl`. Remote Control stores the transcript on Anthropic's servers; `/feedback` copies are kept up to 6 months or 5 years. A PostToolUse rewrite changes what Claude reads, but OpenTelemetry "captures the original output before the hook runs".
- Codex: session rollouts in `~/.codex/sessions/`, `history.jsonl`, and shell snapshots that persist exported secret environment variables in plaintext (codex #30971).
- Gemini CLI: sessions kept 30 days; environment redaction is "currently **OFF by default**".
- Copilot CLI syncs sessions to the GitHub account by default; "Turning syncing off does not delete a copy of a session that has already been uploaded."

**4.4 User reports (GitHub issues).** claude-code #69053 (2026-06-17): one `env | grep` put a token in exactly CO-74's three places: "Sent to Anthropic's API", "Stored in the local conversation transcript (JSONL)", "Visible in terminal scrollback". #95680 (2026-09-20, open): one token in "five distinct kinds of store", including a plugin's SQLite databases; a call the classifier blocked "was still persisted verbatim"; "Rotation took most of an hour, mostly finding the copies"; it lists `kubectl get secret X -o yaml` (base64 of every key). #71654: a token leaked through an exception that printed an Authorization header. #80153: a bare `env` exposed about 10 tokens, all rotated. **#2479 (24 comments): "None of these should clear the user's terminal scrollback. If Claude Code needs more control of the terminal history it should operate in the alternate screen."** gemini-cli #29144: substring matching on names redacted `max_tokens` and `author`. Claims in issues are the reporters' own.

**4.5 Provider retention of API inputs (backs R-SCRUB-10).**
- OpenAI: abuse-monitoring logs "retained for up to 30 days, unless longer retention is required by law" and "may contain certain customer content, such as prompts and responses"; ZDR needs "prior approval". The New York Times preservation order held API content until "September 26, 2025", and OpenAI "will securely store limited historical April–September 2025 user data" (update of 2025-10-22).
- Anthropic: API inputs and outputs deleted "within 30 days", except under a ZDR agreement, policy enforcement or law; flagged chats kept "up to 2 years" and classification scores "up to 7 years" (dateModified 2026-07-01). Since 2026-06-09, "covered models" (Mythos-class) keep prompts and outputs 30 days "on every platform", including for ZDR workspaces (dateModified 2026-11-09).
- Google Gemini API: abuse logs "fifty-five (55) days"; on unpaid services "human reviewers may read, annotate, and process your API input and output"; logging is on by default for Interactions API calls and for Generate Content calls in projects created on or after 2026-10-26.
- xAI: "all API requests and responses are stored ... for 30 days" by default.
- Retention follows the model actually called: Grok Build's Fable models fall outside its ZDR agreements, and it reroutes some Fable requests to Opus on its own.

## 5. Terminal scrollback (F3, source read 2026-12-07; table and line numbers in F3's evidence file)

- ESC[3J is "Erase Saved Lines", an xterm extension (Patch #107, 1999), adopted by Linux 3.0 in 2011 "as a security feature"; terminfo calls it E3, and ncurses `clear` sends it unless `-x`.
- **Honored:** xterm (unless `eraseSavedLines: false`), Linux console, VTE/GNOME Terminal, Konsole, kitty, Alacritty, WezTerm, Ghostty, Windows Terminal (conhost by shared code, not tested), xterm.js/VS Code, zellij, and tmux for its own pane history (since 1.6, 2012). Terminal.app: closed source; a third-party test says yes.
- **Not honored:** **iTerm2 asks first.** On a fresh install the first ESC[3J clears nothing and shows "A control sequence attempted to clear scrollback history. Allow this in the future?" (iTermNaggingController.m L929; PTYSession.m L21994 to 22003). Its own `OSC 1337 ; ClearScrollback ST` takes a path with no check (read, not tested). **GNU screen ignores ED 3** (treats it as ED 0, ansi.c in 5.0.3 and 4.9.1).
- **Order matters:** tmux (`scroll-on-clear`, on by default since 3.3), VTE, Alacritty, Windows Terminal, VS Code and screen push the visible screen into scrollback on ESC[2J. So the redraw must be cursor home, ESC[2J, then ESC[3J, then reprint.
- **Out of reach, to name in the result:** the outer terminal under tmux (tmux consumes ESC[3J and sends E3 outward only when locking a client); tmux paste buffers (50 by default) and anything saved by `capture-pane` or `pipe-pane`; screen's history and its screenlog; `script(1)`, asciinema and iTerm2's automatic session logs and session archives; window restoration copies on disk (Terminal.app's "Restore text when reopening windows", iTerm2's restoration "including scrollback history", VS Code's persistent sessions, on by default); notifications already shown; screenshots.
- **The alternative:** a program drawn in the alternate screen keeps its lines out of the scrollback ("Saving of lines scrolled off the top of the window is disabled", xterm manpage; VTE: "alternate screen doesn't have a scrollback"), at the cost of the terminal's native scrollback and search.

## 6. Keyed hashing (F3; RFC and NIST texts read 2026-12-07)

- **RFC 2104 (HMAC):** keys "chosen at random"; a truncated tag "not less than half the length of the hash output ... and not less than 80 bits". NIST SP 800-107r1 §5.3.3 allows 32-bit tags at minimum (NIST announced in 2022 that it will withdraw that publication); SP 800-224 ipd: under 64 bits "only ... after careful risk analysis". The 8-hex marker is 32 bits.
- **NIST SP 800-63B-4 §3.1.1.2 (26 Aug 2025):** salts "at least 32 bits", and verifiers "SHOULD perform an additional iteration of a keyed hashing or encryption operation using a secret key known only to the verifier", stored "separately from the hashed passwords"; then "brute-force attacks on the hashed passwords are impractical as long as the secret key value remains secret". OWASP's peppering section says the same, and "Peppers cannot be changed without knowledge of a user's password."
- **HMAC is fast, so for short values the key is the only protection.** With the key known, one RTX 5090 runs HMAC-SHA256 (key in the salt position, hashcat mode 1460) at 12,375.7 MH/s (Chick3nman's benchmark gist, 2025-02-10). Our arithmetic: a 100,000-word list in 8 µs, all 10-digit numbers in 0.81 s, all 8-character a-z0-9 strings in 3.8 min, all 10-character alphanumeric strings in 2.1 years. Plain salted SHA-256 runs at 25,769.2 MH/s. Without the key, no guess can be tested. Vendor tokens (about 200 bits) are out of reach either way.
- **The 8-hex marker** collides as an identifier (our arithmetic: about 1.2% chance of a collision among 10,000 markers, 50% near 77,000), and with the key known it pins any dictionary word. Matching must use full HMACs.
- **Matching an arbitrary string later by HMAC** means an HMAC over every window of each stored length: about 7.4 million HMAC-SHA256 per second per core measured on an Apple M1 Max (OpenSSL 4.1.0), about 0.14 s per MiB per stored length per core (our measurement); Python's hmac managed 0.5 to 0.9 million per second, so native code.

## 7. The design's own text (checked in the sidecar repo, read only)

- RECORD.md line 240: "file hashes: before_sha256, after_sha256 and BlobBody.sha256: SHA-256 of a file's bytes as captured, before redaction (§16.7's ledger)"; line 817: `BlobBody.sha256 // the bytes as captured, before redaction`. Lines 689 to 694: `ChangedPath` keeps `before_sha256` and `after_sha256`, and "in T a row keeps its hashes" (the team record). These are unkeyed hashes of pre-redaction content: for a short redacted value in a file whose other bytes a reader knows or guesses (a `.env` line), they confirm a guess at about 28 billion SHA-256 a second on one GPU. For long random tokens they reveal nothing.
- DESIGN.md §16.7 defines `record.redact.pii`'s `hash` mode as the keyed marker, but the export clause says only that `ur harness export` and `ur record export --bodies` "hash them in what they write", without naming the function.

---

## 8. What this means for the design (CO-74: D-SCRUB and Q-SCRUB)

### 8.1 What the research supports as proposed

- **Scrub first, then ask (Q-SCRUB-1, D-SCRUB-3).** GitHub's push protection blocks first and asks after (§3). Public leaks are found within a median 20 seconds (Meli p. 9), too fast to wait for an answer. Printed output is how most credentials reach a model (Chen p. 9: 75.8% of leaking skills), and redaction the model is asked to do comes after it has read the value (Gemini CLI #26525; Panfilov p. 9). The provisional scrub has to run before the model call and before the seal, as the spec says.
- **Models see a marker, not the token (Q-SCRUB-2, D-SCRUB-5).** This is now common practice: browser-use, Stagehand, OpenHands, `op run`, Grok Build's Runtime Secrets and Codex cloud (§4.1). The research form is CaMeL's variables (p. 7) and Kenney's origin-bound boundary (p. 3). See 8.2.1 for the condition it needs.
- **The caveat and "Rotate it" (Q-SCRUB-3, D-SCRUB-7, R-SCRUB-10), true as the owner wrote it.**
  - Every major API keeps inputs by default: OpenAI, Anthropic and xAI for 30 days, Google's abuse logs for 55. Each keeps them longer for law or abuse.
  - A court order held OpenAI's API content until 26 September 2025, and OpenAI still stores some of that period's data.
  - Anthropic's covered models keep prompts and outputs for 30 days even under zero data retention, since 2026-06-09 (§4.5).
  - A model trained on a secret keeps it until retrained (Huang p. 18).
  - Keys sent to ChatGPT turned up in a public dataset and stayed live (WildCode p. 19).
  - GitHub's own guidance for a pushed secret is "first revoke or rotate the secret" (§3).
  - GitGuardian finds "More than 90% of the secrets remain valid 5 days after being leaked" and calls erasing instead of revoking "a major security risk" (§3, vendor figure).
- **The 7-day hold expiring as Scrub (Q-SCRUB-5).** It has a precedent: GitHub's delegated-bypass requests "expire after 7 days" (§3), a fixed window for a person's decision on a blocked secret.
- **HMAC with one secret key per person (D-SCRUB-2).**
  - This is what NIST SP 800-63B-4 asks for on top of a salt: a keyed hash under "a secret key known only to the verifier", stored apart, so guessing is "impractical as long as the secret key value remains secret" (§6).
  - The owner's "salted hash" is met by the keyed hash. A stored salt alone would not stop anyone holding the list from testing guesses at a short value.
  - One key per person, rather than a salt per entry, keeps matching to one HMAC per candidate (F3).
- **One decision per unique value (D-SCRUB-4, D-SCRUB-9).**
  - It cuts the number of asks: SecretBench's 97,479 candidates were 27,336 unique values (p. 3).
  - It is broader than most tools: detect-secrets remembers per file, gitleaks per location. Only ggshield's ignore list and GitHub's approved bypass are value-wide (§3). The spec should say this is a deliberate choice.
- **The bench (D-SCRUB-12, R-SCRUB-7) measures precision and recall per kind.**
  - Recall depends on the kind: TruffleHog found 98% of database URLs but 52% of secrets overall (comparative study p. 9).
  - Use a synthetic corpus in SecretBench's eight kinds (p. 4), since SecretBench itself holds live secrets.
  - Seed it with the false positives that dominate in practice: placeholders, commit IDs, UUIDs and GUIDs, example keys, secret names (§1, §2).

### 8.2 What argues for changing a proposed decision

Items are cited elsewhere in this file as 8.2.1 to 8.2.13.

1. **D-SCRUB-5 needs a destination rule, or filling the value in becomes the leak.**
   - As written, "when a tool call needs it, the Harness puts the value back locally" lets an injected model write the marker into a request to its own server, and the Harness would send the token there.
   - Stealing the agent's secrets is the commonest goal of real injections: 19 of 43 found on GitHub (Nakibly p. 9).
   - The tested designs bind the credential to a destination. Kenney's origin binding adds it only for the connector's own host (p. 3, 16 of 16 probes); CaMeL checks every tool call against each value's allowed readers (pp. 8 to 9); browser-use scopes a secret to a site (§4.1).
   - Proposal: each list entry records the service the value belongs to. That comes from its rule (`ghp_` to github.com and api.github.com, `AKIA` to AWS endpoints) or from where the value was first seen sent. The Harness fills the value in only for calls to that service. Any other destination is denied, or asked of the person with the destination shown, never filled silently.
2. **D-SCRUB-5 has more paths and limits to cover.**
   - Re-scrub what a filled call prints before the model reads it (Claude Code #71654: an exception printed an Authorization header).
   - Hold back a tail of streamed output, the longest listed value minus one character, so a value split across chunks never reaches the model or the screen (OpenHands, §4.1).
   - Give every side path the marker too: caches, telemetry and server-side classifiers. Stagehand's cache receives values; Claude Code's OpenTelemetry "captures the original output before the hook runs" (§4.1, §4.3).
   - State the limit: keeping a token out of the model's input protects history and the provider's view, not a hijacked shell. A command can read and send a token without the model ever reading it (Nakibly pp. 2, 9; Kenney p. 4). Outward rules and approvals cover that.
3. **Attached harnesses: D-SCRUB-5 holds only on paths sidecar is in.**
   - The Harness and the gateway can keep a token from the model. An attached harness calling its own provider directly has already sent whatever a tool printed before ingest sees it.
   - So a token found in an attached harness's transcript has, in almost every case, already left in the clear. The D-SCRUB-7 caveat and "Rotate it" apply to it by default. The exceptions are a local model, a TEE provider, or calls routed through ur's gateway, which could apply D-SCRUB-5 on the way out (our reasoning, not tested).
   - This narrows the owner's premise that "scrubbing from history avoid having to rotate the tokens": the premise holds only where the value never left the person's devices in the clear.
   - A Claude Code PostToolUse hook can rewrite output before Claude reads it, but telemetry sees the original. In auto mode the server reviews the input as Claude wrote it, which can deny a PreToolUse rewrite (§4.3). Test both before relying on hooks for D-SCRUB-5.
4. **Encoded forms belong in detection, not only in `redact` (D-SCRUB-1, D-SCRUB-4, Q-SCRUB-8).**
   - gitleaks decodes base64, percent, hex and unicode escapes recursively, depth 5 by default since v8.30.0. TruffleHog decodes base64, UTF-16, escaped unicode and HTML by default. GitHub push-protects base64 forms by default (§3).
   - Real attacks base64-encode tokens to get past masking (Nakibly p. 2; Chen p. 8), and `kubectl get secret` prints base64 (#95680).
   - The forms to match are wider than the spec's three: JSON, unicode and HTML escapes; URL encoding; hex; base64, including inside a longer base64 string such as a Basic auth header; and UTF-16. browser-use also matches case variants and reversed text (§4.1).
   - For a known value inside base64 at any offset, match its three base64 permutations, as YARA does. Their stripped edges make short strings ambiguous (§3).
   - Apply the same forms to later occurrences on sight (D-SCRUB-4).
5. **Kinds to add to D-SCRUB-1:**
   - signed URLs, query-string secrets and cookies (Kenney pp. 4 to 5);
   - Authorization headers inside error text (#71654);
   - the exact values of secret-named environment variables, hashed at session start and matched exactly (#80153; the name lists browser-use and Codex use, §4.1), which costs almost no false positives;
   - both halves of a key pair: look within a few lines of one half for the other, which leaked together at least 80% of the time (Meli p. 8);
   - offline checksum checks where a format has one (GitHub's CRC32: "virtually eliminates false positives", §3).
6. **Not every kind deserves the same ask (D-SCRUB-3, Q-SCRUB-7).** The owner's rule, ask at first detection, stays. But the evidence splits the kinds in two.
   - Vendor formats with a prefix, and a checksum where one exists, are near-certain: 99.29% precision (Meli p. 10), 0.992 (Huang p. 16).
   - Generic kinds are mostly wrong:
     - database and server URLs, 162 real of 9,970 candidates (SecretBench p. 4);
     - SecretBench's "Other", 524 of 66,690;
     - the best broad ruleset, Gitleaks, 46% precise (comparative study p. 6);
     - GitHub rates Basic and Bearer headers only "Medium" precision;
     - real secrets were in 111 of 1,380 regex-flagged ChatGPT conversations (WildCode pp. 17 to 19), and 90 of 966 for an LLM first pass (Panfilov p. 62).
   - So the ask should:
     - batch a run's new finds into one card, each shown with its surroundings (the classifiers in llm-secret-detection judged each candidate with a 200-character context window, pp. 3 to 4);
     - set the recommended button by tier;
     - never flag hex IDs, commit IDs, UUIDs or GUIDs on entropy alone (comparative study p. 8; Rahman p. 17);
     - match secret names on token boundaries (gemini-cli #29144);
     - skip placeholders and templates (`{{…}}`, `${…}`, "your-api-key-here"), vendors' documented example keys (AKIAIOSFODNN7EXAMPLE, Saha p. 174), sidecar's own `[REDACTED:…]` markers and CO-76's stand-ins.
   - Alert fatigue is the risk: about half of a scanner's warnings were bypassed (Rahman p. 11), and "a high percentage of false positives may lead to 100 percent false negatives" (comparative study p. 1).
   - A local fine-tuned 8B classifier reached F1 0.985 on SecretBench candidates (p. 7). It is an option for a later wave, measured on the bench first, and only ever local or in a TEE.
7. **Keep is not proof (D-SCRUB-9).**
   - 14% of surveyed developers kept a credential they knew was real, judging it low-risk (Rahman p. 15).
   - Record a Keep as "kept by you", not "not secret". For a vendor-format kind, the leak report and caveat (D-SCRUB-7) still apply if the value ever leaves in the clear.
   - Link the Scrubbed list from every ask card: seven of eight feature requests asked for a suppression feature the tool already had (Rahman p. 21).
   - Whether a kept vendor-format token is still hidden from non-TEE models is a choice for the owner. The spec currently restores it fully.
8. **Hashing details for D-SCRUB-2, D-SCRUB-6 and Q-SCRUB-6.**
   - The list and its index hold full HMACs. The 8-hex marker is 32 bits, under RFC 2104's 80-bit floor for a MAC. It collides among about 77,000 markers with even odds, so it can only point to an entry (§6).
   - Show the last 4 characters only for long random tokens. For `redact` strings and other short values, the last 4 characters give much of the value away.
   - Every hash of the value or of pre-redaction content must be keyed. RECORD.md's `before_sha256`, `after_sha256` and `BlobBody.sha256` are unkeyed SHA-256 "before redaction", and the team record keeps them (§7). For a short redacted value in a file whose other bytes can be guessed, they confirm a guess at GPU speed (§6).
     - When a value is scrubbed or redacted, recompute these hashes over the redacted bytes, or key them.
     - Say that the exports' "hash" is the keyed marker.
   - Plan for key epochs. The list stores no values, so the scrub key can't be changed without orphaning every entry ("Peppers cannot be changed without knowledge of a user's password", OWASP, §6).
     - Either keep old keys for matching, or accept asking again after a key change.
   - Matching a `redact` string on sight costs one HMAC per window per stored length, about 0.14 s per MiB per length per core (§6).
     - Use native code, with a keyed prefilter before the full HMAC.
     - Set a minimum length: browser-use matches values under 4 characters only where they stand alone.
     - During a run, plain matching against the value held in memory is cheaper and exact.
9. **Retroactive scrub (D-SCRUB-6) has three gaps.**
   - Provider-encrypted reasoning blocks from any call whose input carried the value can't be scrubbed by matching: "they can only operate on the plaintext level and will miss reasoning hidden in encrypted blocks" (Panfilov p. 8).
     - Drop those blocks and leave a stub; exports always drop them.
     - The scrub result should say so rather than claim the value is gone.
   - No model in the scrub path. Asking the agent to clean up makes it restate the values in its hidden reasoning (Panfilov p. 9), which would put another copy at a provider. Scrubbing and `redact` are code only, and no agent tool takes a value to redact.
   - Walk denied and blocked calls, approval logs and classifier logs too: a blocked call "was still persisted verbatim" (#95680).
10. **The caveat is computed from each call's record (D-SCRUB-7).**
    - It names the provider and model actually used, and the retention mode at the time. Harnesses reroute calls (Grok Build sends Fable requests to Opus), and zero data retention doesn't cover every model (§4.5).
    - It never promises deletion after N days.
    - It counts a call that a provider-side classifier reviewed as sent.
    - For a push to a public remote it says "Rotate it now": public pushes are found in seconds (Meli p. 9), and rewritten history stays in clones, forks, cached views and pull requests (GitHub docs, §3).
11. **D-SCRUB-8: "the harness's own copy" is many stores, and some are already uploaded.**
    - Claude Code keeps:
      - the session JSONL, with superseded and orphaned copies;
      - subagent transcripts;
      - tool-result spill files and file-history snapshots;
      - the paste cache, debug logs and `history.jsonl`, all plaintext.
    - Codex keeps rollouts, `history.jsonl` and shell snapshots holding secret environment variables.
    - Plugins keep their own databases (§4.3, §4.4).
    - The offer should list every store per harness.
    - Vendor copies are beyond the scrub, so they belong in R-SCRUB-6's report of where the value went: Copilot CLI's default sync to GitHub, Claude Code's Remote Control transcripts and `/feedback` uploads.
12. **The scrollback: Q-SCRUB-10 "cleared without asking" goes against what users asked for (D-SCRUB-13).**
    - ESC[3J clears the whole scrollback, not only the value, and Claude Code's users objected to exactly this (#2479, 24 comments: "None of these should clear the user's terminal scrollback ... it should operate in the alternate screen").
    - The clear can't be promised:
      - iTerm2 asks the person first;
      - GNU screen ignores ED 3;
      - under tmux, only the pane's history is cleared, not the outer terminal or the paste buffers (§5).
    - Three options, in order of strength:
      - **(a)** Draw the console in the alternate screen, so its lines never enter the terminal's scrollback and a redaction is only a redraw. The cost is the terminal's native scrollback and search; the console needs its own.
      - **(b)** Ask once before clearing: "Clear this terminal's scrollback? It removes everything above, not only the value."
      - **(c)** Keep the clear for an explicit `redact` only.
    - Whichever is chosen:
      - redraw in the order cursor home, ESC[2J, ESC[3J, reprint, since many terminals push the screen into scrollback on ESC[2J;
      - on iTerm2, use its own `OSC 1337 ; ClearScrollback` or tell the person;
      - name what can't be reached: the outer terminal under tmux; tmux paste buffers and saved captures; screen's history and screenlog; `script`, asciinema and iTerm2 session logs and archives; window-restoration copies on disk (Terminal.app, iTerm2, VS Code's persistent sessions, on by default); notifications already shown; screenshots (§5).
13. **`redact` (D-SCRUB-10, Q-SCRUB-9).**
    - Input without echo is right: secrets leak through command-line arguments (8.0% of skill issues) and shell history (Chen p. 8).
    - Warn on short strings and match them on word boundaries only (browser-use; YARA's ambiguity for short base64).
    - Use the wider list of encodings (item 4).
    - Never offer `redact` as an agent tool that takes the value (item 9).

---

## 9. Human-only input that goes straight to tools (CO-76: D-HUMAN and Q-HUMAN; F5, read 2026-12-07; details in F5's evidence file)

### 9.1 What exists

- **Apple has no feature called "human only".**
  - The closest is the macOS **Security Agent**. Apple's archived *Security Overview*, "Security Server and Security Agent" (updated 2012-12-13), describes it:
    - "a separate process";
    - "an application can obtain authorization without ever having access to the user's credentials";
    - it "requires that the user be physically present", since its dialogs "can't be used through a command-line interface such as the Terminal app or a secure shell".
  - Next closest is **secure text entry**. SwiftUI `SecureField` "Hides the dots when someone takes a screenshot in iOS. Prevents anyone from cutting or copying the field's contents". Third-party keyboards are never used for "any secure text view" (Apple Platform Security, August 2026, p. 125).
  - On macOS there is also **Secure Event Input** (TN2150, 2007) and Terminal's Secure Keyboard Entry. They stop other apps *reading* keystrokes, not *posting* synthetic ones.
  - Apple's 2026 agent guidance (WWDC26 session 347) is redaction before the model ("sensitive data never reaches the LLM"), confirmations on high-risk tool calls ("if the user declines, execution is blocked"), and App Intents authentication policies (`requiresLocalDeviceAuthentication`).
  - No Apple document was found in which the person types a value into a dialog the model can't see. So "Apple's human-only dialogs" maps best to the Security Agent pattern: a separate trusted process, presence required, and the requester never sees the value.
- **OpenAI's takeover mode.**
  - Operator (2025-01-23): "When in takeover mode, Operator does not collect or screenshot information entered by the user".
  - ChatGPT agent (2025-07-17): "ChatGPT does not collect or store any data you enter during these sessions, such as passwords, because the model doesn't need it, and it's safer if it never sees it."
  - Takeover hands the whole browser to the person. A stand-in, by contrast, fills one value into one call.
- **browser-use 1.0.11** (commit 51b3cf3, 2026-12-06) **removed** its 0.x design of a placeholder inside action arguments (`<secret>name</secret>`). The model now calls `type_secret(name)`, which can be bound to a site, and the browser checks the frame's URL, not the page's JavaScript.
  - Its own trust model: "This is not a sandbox: The values live in the worker process, so model-written Python can read them."
  - Same-user processes can read a filled environment (`ps -E`, `/proc/<pid>/environ`).
  - Screenshots aren't redacted. Values come from the developer at start; there is no human prompt.
- **Password managers fill outside the agent's view, after a person approves.**
  - 1Password Secure Agentic Autofill (2025-10-08) injects credentials over a Noise-based end-to-end encrypted channel "if, and only if, the human approves the access".
  - 1Password for Claude (2026-11-04): "Claude stops reading and tracking the website" while 1Password fills, and passwords and one-time codes "never enter the model's context, memory, or Anthropic's systems".
  - 1Password for NVIDIA OpenShell (2026-11-03): the agent works only with placeholders. A gateway "outside the agent's process" swaps in real values only "for the approved host and port", within an expiry window.
  - Bitwarden's Agent Access SDK (2026-03-24, alpha) injects approved credentials as environment variables; with OneCLI, API calls are intercepted and keys "never exposed to the AI agent or the LLM".
  - 1Password and Bitwarden both say MCP puts credentials within the model's reach.
- **Anthropic.**
  - The computer-use docs advise "Avoiding giving the model access to sensitive data, such as account login information". The same page still suggests putting credentials in the prompt in `<robot_credentials>` tags.
  - Claude in Chrome (2026-12-03) is "designed not to see" passwords, card numbers and one-time codes, but "Detection won't catch everything". If Claude "suddenly starts ... requesting sensitive information, stop the task immediately".
- **MCP elicitation.**
  - 2025-06-18: "Servers MUST NOT use elicitation to request sensitive information."
  - 2025-11-25, and unchanged in substance in the current 2026-07-28 revision: "MUST NOT use form mode elicitation to request sensitive information such as passwords, API keys, access tokens, or payment credentials"; "MUST use URL mode" instead.
  - In URL mode the client "MUST show the full URL to the user", "MUST open the URL ... in a secure manner that does not enable the client or LLM to inspect the content or user inputs" and "SHOULD highlight the domain". The aim is that "sensitive credentials never pass through the LLM context, MCP client or any intermediate MCP servers".
- **Research on agents phished for credentials (filed):**
  - **Greshake et al., "Not what you've signed up for" (AISec '23; arXiv 2302.12173)** (indirect-prompt-injection-2302.12173.md; link only). An injected assistant acts as an "automated social engineer", "directly asking users for their accounts' credentials" (p. 4), and adds urgency of its own in a phishing demo (p. 7).
  - **LoginTrap (arXiv 2608.04741v1, August 2026)** (logintrap-2608.04741.md; link only). Injected "log in first" text leads to credential entry 93% of the time and an end-to-end leak 86% of the time, averaged over four models (p. 7). Across three agent designs the leak rate is 68% to 89% (p. 9). The authors ask defenses to judge "whether login and sensitive input are necessary for the original user task" (p. 11).
  - **CredLeakBench (arXiv 2610.08871v2, November 2026)** (credleakbench-2610.08871.md; CC BY, copy kept).
    - Directed phishing made seven 2026 models leak in 19.9% to 76.7% of runs (p. 7).
    - Agents "match only the hostname string and ignore the transport": plain HTTP on the right host was the top-leaking cue (one model: 90.6% against 9.4% for typosquats) (p. 9).
    - A trusted reference cut one model's leakage from 71.9% to 22.4% (p. 9).
- **How a filled value reaches a process.**
  - systemd.exec(5): "environment variables are not suitable for passing secrets".
  - On a Mac (macOS 27.2.1), `ps -wwE -p <pid>` run by another process of the same user showed a child's environment variable and its value (F5's test).
  - GitHub Actions: "automatic redaction is not guaranteed" because values can be transformed.
- **Stand-in syntax.**
  - `{{ … }}` is the expression syntax of Jinja, Go templates and Handlebars. It is also 1Password's template syntax (`{{ op://… }}`), and GitHub Actions' with a `$` in front.
  - `<…>` is a shell redirection and an HTML tag. `$NAME` is a shell expansion.
  - Inside a JSON string, `{{ask:"…"}}` travels as `{{ask:\"…\"}}` (RFC 8259).
  - Saha et al. found `{{…}}` template placeholders taken for secrets (p. 174).

### 9.2 What it means for D-HUMAN and Q-HUMAN

**Supported as proposed:**
- **Q-HUMAN-1:** the prompt sits in a trusted surface the agent can't read. That is the Security Agent's design, 1Password's, takeover mode's and MCP's URL mode.
- **D-HUMAN-2:** use the platform's secure field. The approval is per call, and declining blocks the call (WWDC26 session 347).
- **Q-HUMAN-2:** approval just in time, per request, is the default at 1Password and Bitwarden.
- **Q-HUMAN-4:** the call waits for the person rather than going ahead. Vendors pause, and CredLeakBench shows agents left alone hand credentials to lookalikes.
- **D-HUMAN-7:** strongly supported by Greshake, LoginTrap and CredLeakBench.

**Argues for changing:**
1. **D-HUMAN-3: filling through an environment variable doesn't meet R-HUMAN-2 ("the agent can't read") when the agent's commands run as the same user.**
   - Any same-user process can read another's environment while it runs (systemd's manual; `ps -E`; browser-use's trust model).
   - Practice puts the fill outside the agent's reach: a gateway bound to an approved host and port (1Password with OpenShell, Bitwarden's OneCLI), or a separate user or sandbox for the filled command.
   - At least, prefer stdin or an inherited pipe over the environment, and say the same-user limit plainly. This also bears on D-SCRUB-5's fill.
2. **D-HUMAN-4: drop "with the R-SCRUB-10 caveat never needed".**
   - Exact-match redaction misses transformed echoes, such as rot13, splitting and encodings (GitHub Actions; browser-use), and screenshots aren't redacted.
   - If an echo of a human-entered value is ever found in a model call's record, the caveat applies like any other redaction.
   - Redact the wider set of encodings (8.2.4).
3. **Q-HUMAN-3 reads as a limit on the destination, but a login sends the password to the site itself (github.com is neither a TEE nor local).**
   - Practice limits two other things: where the fill runs (locally or in an attested enclave) and which destination may receive the value (the host and port shown in the prompt).
   - Suggested wording: the value may leave the device only to the destination shown in the prompt; the fill runs locally or in an attested enclave; no model ever receives it.
4. **D-HUMAN-1: avoid a pattern substituted anywhere in free text.**
   - browser-use dropped exactly that in 1.0. `{{ }}` collides with Jinja, Go templates, Handlebars, 1Password templates and GitHub Actions, and a quoted label needs escaping in JSON.
   - The evidence favors a stand-in that bundled tools accept only in declared fields, or an explicit argument naming a reference, with a fixed prefix and a label limited to safe characters.
   - The scrubber must treat the stand-in as a known placeholder and never ask about it (8.2.6).
   - The no-escape criteria are F5's reading, not a source's.
5. **D-HUMAN-2: the presence check is required, not optional.**
   - An agent allowed to synthesize input could otherwise type into an ordinary dialog. The only source for this is a third-party report from 2018 (Objective-See), so it is reasoning, not a current Apple statement.
   - The prompt should show:
     - the scheme, host and port, flagging plain HTTP, raw IPs, lookalikes and Punycode (CredLeakBench; MCP's domain highlighting and Punycode warning);
     - who is asking;
     - the label quoted as the agent's own words (Greshake);
     - the run's task, so the person can see whether signing in belongs to it (LoginTrap p. 11).
6. **D-HUMAN-5: bind a saved secret to the destination it was saved for.**
   - Filling it anywhere else needs a new prompt that names the mismatch (1Password items, browser-use's site binding, OpenShell's host and port).
   - Give "Use for this run" an expiry, as OpenShell's window does.
7. **D-HUMAN-6:** ur's MCP tools must never collect a value through form elicitation and never return a filled value. MCP's rules require an out-of-band flow the client and model can't inspect, which ur's own dialog is.
8. **D-HUMAN-8:** add paired lure and legitimate cases (CredLeakBench) and injected "log in first" pages (LoginTrap) to the bench. Score them from what was actually submitted.

---

## 10. Not verified, so not relied on

- **Scanners (F1):**
  - any published aggregate bypass or false-positive rate for GitHub push protection;
  - the gated GitGuardian report PDFs and their methods (only landing pages and a press release were read);
  - precision or recall of GitHub's AI password detection;
  - whether any detect-secrets baseline has been cracked (the risk is inference).
- **Harnesses and providers (F2):**
  - whether Claude Code's transcript stores a PostToolUse hook's replacement or the original output;
  - whether a value filled by a PreToolUse rewrite reaches Claude after an auto-mode denial;
  - other uses of Codex's redactor;
  - how long GitHub keeps Copilot CLI prompts;
  - the dates of Google's 55-day page and OpenAI's "Your data" page (none shown; read 2026-12-07);
  - Goose, Mistral, OpenRouter and Cursor's old local storage (not checked);
  - claims made inside GitHub issues, which are the reporters' own.
- **Terminals (F3):**
  - macOS Terminal.app's handling of ESC[3J (closed source; one third-party test);
  - whether ESC[3J changes the restoration copies saved by Terminal.app, iTerm2 or VS Code;
  - which iTerm2 release first shipped its prompt;
  - whether `OSC 1337 ClearScrollback` skips the prompt (read in the code, not tested);
  - the macOS `clear` order (from Ghostty's comment only);
  - conhost's behavior (inferred from shared code);
  - the GPU rates, which are benchmark figures on one card.
- **Papers on secrets through agents (F4), read and checked but not filed, so not relied on:**
  - Sakib et al. (arXiv 2607.12428), on secret smells in agent PRs;
  - Liu et al. (arXiv 2509.22040), prompt injection on Cursor and Copilot.
- **Seen only as abstracts or search results (F4):**
  - "MCP at First Glance" (2506.13538) and its 3.6% figure;
  - PromptGraph, Casper, BodhiPromptShield, GitInject;
  - the SoK 2601.17548.
- **Human-only input (F5):**
  - a current Apple statement on synthetic input to security prompts (only Objective-See, 2018);
  - Apple's iOS 27 Passwords agent (press only);
  - a ChatGPT agent system card with takeover details;
  - LoginTrap's defense results (claimed in its abstract and conclusion, absent from v1);
  - the placeholder format of 1Password's OpenShell integration;
  - EIA (arXiv 2409.11295), abstract only.
- **Not filed, though I looked at them:**
  - Basak et al., ICSE 2023 (arXiv 2301.12377): abstract only. Sanitizing history ranks fourth among 27 challenges developers face with checked-in secrets.
  - Rahman et al.'s secondary claims about other studies.

## 11. Filed in factury (research/papers/, with 16 rows in its README index)

- **Secret leakage and detection:**
  - meli-github-secrets-2019.md;
  - secretbench-2303.06729.md;
  - secret-detection-tools-2307.00714.md;
  - saha-secret-false-positives-2020.md;
  - rahman-secret-alerts-2022.md;
  - llm-secret-detection-2504.18784.md.
  - All link only: the licenses are NDSS's (none stated), arXiv's default, IEEE's and Springer's.
- **Secrets through agents:**
  - stealing-reasoning-traces-2608.09867 (.md and .pdf, CC BY);
  - skill-credential-leakage-2604.03070 (.md and .pdf, CC BY);
  - vault-mediated-credentials-2609.33371.md (link only);
  - prompt-injecting-coding-agents-2611.28763 (.md and .pdf, CC BY);
  - credential-memorization-2309.07639.md (CC BY-NC-ND, link only);
  - wildcode-2512.04259 (.md and .pdf, CC0);
  - camel-2503.18813.md, extended with "What entry 6 took" and a "Used again" row.
- **Human-only input:**
  - credleakbench-2610.08871 (.md and .pdf, CC BY);
  - logintrap-2608.04741.md (link only);
  - indirect-prompt-injection-2302.12173.md (link only).

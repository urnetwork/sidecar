# ENGINE.md: what we changed in the engine for local models

For a code review. It says what each change to the engine is for, how it works, what it must never do, and what isn't proven yet.

| | |
|---|---|
| What it is | A fork of Google's [LiteRT-LM](https://github.com/google-ai-edge/LiteRT-LM), tag `v0.21.0` (Apache-2.0) |
| State reviewed here | Commit `d35372cc` of branch `ur/v0.21.0`, 2026-12-31. What came after it is in sections 5 and 10 |
| Size | 91 commits. Code: 15,972 lines added, 1,125 removed. Tests and test tools: 18,326 lines added |
| Built on | LiteRT `e12b78b3` and ML Drift `22c0ba79`, the versions that `v0.21.0` names |
| Published | [urnetwork/litert-lm](https://github.com/urnetwork/litert-lm), branch `ur/v0.21.0`, since 2027-01-01. This text goes up to `5d02efce`: 147 commits, 84 patches |

**Where it stands.** All 186 test programs of the engine pass at the published commit, on a Mac's processor and with made-up models. For 83 of the 84 patches the gate has shown that its tests notice when it's missing or broken, and pass with it, those for the eleven findings of [the review](ENGINE-REVIEW.md) included: see [Proof](#6-proof). Speed and memory have a first measurement on a busy Mac. No release carries this engine.

Three texts go deeper. `PATCHES.md` in the fork has cause, test, limits and cost of every change. `c/turns.h` is the contract of the new C functions. [DESIGN-THIRD-PASS.md](DESIGN-THIRD-PASS.md) entries 11 to 13 have the decisions.

## Contents

1. [Why we changed it](#1-why-we-changed-it)
2. [Rules that every change keeps](#2-rules-that-every-change-keeps)
3. [The parts of the engine](#3-the-parts-of-the-engine)
4. [The changes](#4-the-changes)
5. [Where to look hardest](#5-where-to-look-hardest)
6. [Proof](#6-proof)
7. [Measurements](#7-measurements)
8. [Known and not mended](#8-known-and-not-mended)
9. [Not part of this review](#9-not-part-of-this-review)
10. [All changes, in order](#10-all-changes-in-order)

## 1. Why we changed it

`ur` runs several conversations on one local model: a person's, and those of agents. Each one starts from the same opening, which is read once and copied. Google's v0.21.0 falls short of that in five ways.

- **Copies mix.** In models with a running state, such as Qwen3.5, one copy goes on from what another one wrote. No error says so.
- **Cost grows with the room, not with the text.** A short question in a context of 32,768 tokens is slower and takes more memory than in one of 4,096.
- **One waits for all.** A person who asks something waits until an agent's whole message is read and answered.
- **Guessing ahead leaks and fails** when conversations are copied, and doesn't work at all for models with a running state.
- **Browsers run out of memory.** Tables that are hardly used are loaded whole.

### Words used here

- **Cache:** what the model has worked out for each token that it read. One entry for each position, so later entries can be hidden by position.
- **Running state:** a summary that every token overwrites. It has no positions, so nothing in it can be hidden or taken back.
- **Copy:** a conversation cloned from another. The two share one cache until their texts differ.
- **Piece:** the part of a prompt that is read in one run, up to 1,024 tokens.
- **Drafter:** a small model that guesses the next tokens. The large model then checks several guesses in one run, called a **round**.
- **Row:** the numbers of one token in a table.

## 2. Rules that every change keeps

Hold the code against these. A change that breaks one is wrong even if its tests pass.

1. **One conversation alone behaves as before.** With turns off, or for the person's conversation, it makes the same runs on the chip in the same order. `OneSessionRunsWhatItAlwaysRan` holds the list of runs. There is one exception: with turns on, an agent's prompt is read in pieces of 128 tokens even when that agent is alone (since `longer-pieces` 256 on a graphics chip). The test doesn't notice, since its model has pieces of 8.
2. **Turns are off unless a caller asks for them.** With `max_open_answers` at 0 the engine does one task after the other, as Google's does.
3. **Refuse rather than answer wrongly.** Where the engine can't step back, bring a copy back or read a file rightly, the next call fails with a reason.
4. **What isn't recognised stays as it was.** The rewrites of a model's graph, the shortened copies and the tables read by rows each check the exact form that they know. Everything else takes Google's way.
5. **Two networks never share a cache.** Between two groups the whole cache is overwritten with zeros. The last token in a sampler on the chip isn't.
6. **`count-at-once` never without `clone-at-the-start`.** Asking for a conversation's token count used to bring its cache to the chip, and our Go relied on that. A library with the first change and without the second mixes conversations.
7. **`rows` never without `borrowed-weights`.** The first one alone breaks files whose output layer borrows the word table.
8. **A library says what it can do.** `litert_lm_get_ur_features()` returns one bit for each promise. Callers look functions up by name and go by the bits, never by a version.

## 3. The parts of the engine

From the caller down to the chip:

| Part | Where | What we changed there |
|---|---|---|
| C interface | `c/turns.h`, `c/turns.cc`, `c/ur_features.h` | New functions only. No function of Google's has another signature |
| Conversation, session, engine | `runtime/conversation`, `runtime/core`, `runtime/engine` | Priorities, groups, progress while reading, deletion without waiting |
| Execution managers | `runtime/framework/resource_management` | Work in steps, turns, places for open answers |
| Resource manager | the same folder, `resource_manager.cc` | Which conversation is in the cache: keep, clear, bring back, forget |
| Executor | `runtime/executor/llm_litert_compiled_model_executor.cc` | Running states, pieces, last token of an answer |
| State | `runtime/executor/litert/state.cc` | What a copy holds, and where it lies |
| Drafters | `runtime/executor/llm_litert_*_drafter.cc`, `llm_litert_verifier.cc` | Buffer names, copying on the chip, two new kinds |
| Tables of embeddings | `runtime/components/embedding_lookup` | Rows read from the file |
| LiteRT and ML Drift | `ur/external/*.patch`, listed in `ur/external/patches.bzl` | Seven patches to packages that the build fetches |

## 4. The changes

Names in `code` are the names of the changes in `PATCHES.md`. [Section 10](#10-all-changes-in-order) has the commit of each.

### 4.1 Copies and running states

**The cause that most of these share.** A copy and its original share one cache, and changing between them only moves a step counter. For a cache that is right, since later entries are hidden by position. For a running state it is wrong: the state stays as the other copy left it.

- **`runtime-state-local-state`.** The engine already had a field for such a state, `RuntimeState::local_state`, but only the executor for neural chips filled it. The one for processor and graphics chip now does too. A copy that has read nothing starts from zeros. Models that keep everything in a cache have no such field, so nothing changes for them.
- **`recurrent-copy-on-the-gpu`.** That copy is made on the chip, and no longer goes through the processor's memory.
- **`recurrent-state-ahead`.** After a step back, a running state has read tokens that no longer count. The next run is refused until a saved state is restored. Before, it answered from the wrong state without a word.
- **`last-word-once`.** The sampler on the chip starts the next step before the engine knows whether the answer has ended. A running state then read the last token of every answer twice. The executor now notes that the token has been read, and a copy takes the scores of that step along.
- **`clone-at-the-start`.** Bringing in a copy at step 0 cleared the shared cache, though other copies were further along in it. It is now cleared only if nobody has read anything into it.
- **`a-switch-that-fails`.** If bringing a conversation back failed, the engine still took the previous one for the one in the cache. Now nobody counts as being there until the switch is through.
- **`no-memory-to-keep`.** Where a copy finds no memory, the answer that needs the chip ends with "unavailable", a code that nothing else in an answer has. That conversation can then only be deleted. The one in the cache stays whole.
- **`verify-buffer-names`.** The verifier lives as long as the engine and kept buffers under names that belonged to a conversation's state. Once that state was gone, the names pointed to freed memory. This is the cause of two faults reported to Google: memory that grows with each request ([#4641](https://github.com/google-ai-edge/LiteRT-LM/issues/4641)) and conversations that fail by chance ([#5301](https://github.com/google-ai-edge/LiteRT-LM/issues/5301)). The names now belong to the model.
- **`one-token-answer`.** An answer that ends with its next token is written without the drafter. A round would write more, and taking it back parted the copy from the cache that it shares.
- **`state-between-steps`** (LiteRT). Where one step of a graph passes its running state to the next, the chip passed over it: each step began from the state before the run. A small copy operation now hands it on. None of our files needs it today, and our file maker still refuses such files, since other libraries would compute them wrongly.

### 4.2 Cost by the text, not by the room

- **`attention-reads-the-text-only`** (LiteRT). Our model files spell attention out: multiply, mask, softmax, multiply. The two multiplications stop at the end of the text. The mask and the softmax between them ran over the whole context, for every token. LiteRT has a newer single operation, `odml.sdpa_transposed`, which stops at the end of the text everywhere. `BoundRuntimeBmmSoftmax` finds the old form in a graph and puts the new operation in its place. It does so only if all of this holds:
  - both multiplications get the end of the text from the same place;
  - keys and values are written by the same operation;
  - one mask serves all heads;
  - masked scores are -1,000 or less, which is a probability of 0;
  - an 8-bit cache has one scale for the keys and one for the values.
- **`copy-holds-one-bank`.** Qwen's files keep their state twice, one to read and one to write. A copy now holds only the one that the next step reads.
- **`copy-holds-the-entries-in-use`.** A copy holds the entries of the text, not the whole context. A cache is stored in the chip's own order, so a copy is made of many byte ranges: about 1,170 for Gemma 4 E2B, worked out from its shapes. `StoredCacheEntries` computes them. If the stored size doesn't fit the order that it knows, the copy is whole, as before. WebGPU only.
- **`one-vocabulary-for-all`.** The library that holds a tool call to its form needs a table of the whole vocabulary. Each conversation and each copy made its own, 96 MiB and 1 to 3 seconds. The tokenizer now keeps one table for all, made once under a lock and never written again.
- **`one-upload`.** A write to a buffer on the chip uploads all of it. Each piece of a prompt did that up to four times for the same buffer. Now it does it once.
- **`products-in-groups`** (ML Drift, WebGPU on Apple chips). A row here is one query head of one token: 8 a token for Gemma 4 E2B, 4 for E4B, Bolt and Qwen. From 17 rows on, so from 3 or 5 tokens on, checking guesses went to a kernel that prepares its weights first. That pays for real weights, which are prepared once, but a cache changes with every step. Up to 64 rows now stay with the kernel that reads the cache as it lies. These numbers are for 16 bits; in 32 bits they are 9 and 32. **The limit of 64 rows is a guess. Its times haven't been measured.**

### 4.3 Loading in a browser

A browser streams the model's file to the chip, has at most 4 GB of memory for the program, and can't map a file.

- **`rows` and `borrowed-weights`.** The tables of embeddings stay in the file, and each lookup reads its token's row. `EmbeddingRows` reads the small graph that belongs to the table once, and then computes what that graph would, bit for bit. It refuses graphs that it doesn't know, and the engine then loads the table whole. Every offset is checked against the table and its section. A file whose output layer borrows the word table gets it in memory while it loads. On the processor it stays there as long as the model does.
- **`two-pieces-of-a-prompt`.** WebGPU takes writes without waiting, so the inputs of every piece of a long prompt lay in memory at once. The executor now marks the queue behind each piece, and holds at most two pieces.
- **`raw-weights`** (LiteRT). The chip held the weights twice: as in the file, and as its kernels want them. The first are now destroyed once the second are made.
- **`streamed-weights-refused`** (LiteRT). For streamed weights, LiteRT puts a number in the place of an address. For weights that aren't quantized it then read from that number. Loading now ends with a sentence that names the weight.
- **`streamed-floats`** (LiteRT and ML Drift). Such weights now go from the file to the chip, which Qwen's files need.

### 4.4 Guessing ahead

A guess that the large model refuses costs nothing in a cache. In a running state it has been read and can't be taken out. So there are two kinds of work here: making rounds safe for running states, and making them wait less.

- **`running-state-drafter`.** A model with a running state runs without a drafter unless its file can step back.
- **Google's open pull request [#5046](https://github.com/google-ai-edge/LiteRT-LM/pull/5046), in four commits.** The check gives the running state after each token, and the engine keeps the one of the last token taken. We took it over before Google merged it, so it needs the same review as our own code.
- **`drafter-that-steps-back`.** #5046 asks for these states by name, and would pass over one whose name it doesn't know. We ask by the kind of each state. A file that lacks one stays without a drafter.
- **`step-back-inside-a-round`.** An answer can end in the middle of a round. The state after the last token kept is then put back.
- **`step-back-on-the-gpu`, `drafter-hand-over-on-the-gpu`, `drafter-rows-on-the-gpu`.** What passes between the large model and the drafter is copied on the chip. The processor waits only to read guesses and checks. WebGPU only.
- **`drafter-whole-round`.** A file may have `mtp_round_<K>`, which makes all guesses of a round in one run. The processor then waits twice a round.
- **`drafter-words`.** A file may name the words that its drafter guesses among. Other words are never guessed, but the large model still writes them.
- **`drafter-dflash`.** A drafter for Nemotron Bolt that guesses a block of tokens in one run, from the inner states of the last 1,024 tokens. A refused guess never reaches the drafter's memory. **No real file has run with it yet.**

### 4.5 Several conversations at once

**Before:** each task ran to its end before the next one began. **Now:** work is cut into steps, and before each step the engine decides whose turn it is. A step is one piece of a prompt, one token, or one round.

```
message ──> place among the open answers ──> TurnTaker ──> TurnPlan: whose step is next?
                                                 │
                                                 └──> ResourceManager: is this conversation in the cache?
                                                        no: keep the other one, clear between groups, bring back
                                                                      │
                                                                      └──> Executor: one step
```

**The steps** (`work-in-steps`). Reading and writing were each written twice, once for each execution manager. They are now one class with a `Step()`. By itself this changes nothing.

**Whose turn** (`whose-turn`, `turn_plan.h`). `TurnPlan` knows no chip and no clock, so each rule is a plain test.

| Rule | Value | Reason |
|---|---|---|
| Others' share while the person's answer is open | 20% | An agent doesn't run into its time limit because its person chats |
| Piece of a prompt beside somebody who writes | 128 tokens | Holds the writer up for 0.1 to 0.3 s, not 1 to 2.6 s |
| Piece of a prompt that isn't the person's | 128 tokens, and 256 on a graphics chip since `longer-pieces` | A person who writes now waits for one of them, or for two |
| Shortest turn | 20 times the last change | At most 5% of the time goes into changes |
| Shortest turn of the others beside the person | 6 times the last change | Holds the person up for a third of what 20 would |

**Who runs the steps** (`sessions-in-turns`, `turn_taker.h`). One thread runs them, and any thread may add work. A conversation keeps the chip until another one needs it, so one conversation alone never pays for a change. Whoever needs the executor besides the steps takes a `Pause`: no step begins while one lives.

**What a caller gets:**

- **`open-answers`:** a bound on open answers, and four priorities. The person's answers aren't counted and are always taken. Beyond the bound a message is refused before anything of it is read, and can be sent again.
- **`cancelled-prompt`:** a cancelled message stops after two pieces at most. Before, 30,000 tokens were read to the end.
- **`count-at-once`:** a conversation's token count is there at once. Rule 6 applies.
- **`made-at-once`:** making and cloning a conversation wait for nobody. A conversation whose answer is still open can't be cloned: the call is refused.
- **`reading-chunks`:** a stream can say how much of its message has been read, so a caller can tell a slow engine from one that hangs.
- **`counts-of-a-turn`:** an answer says how many tokens it read and wrote, without those that were taken back.
- **`clone-ends-alone`, `original-of-a-deleted-clone`:** a clone that is cancelled or deleted no longer takes its original along.
- **`steps-from-outside`:** in a browser the page calls `litert_lm_engine_run_steps()`, which runs steps for a given time and returns. Besides it, only forgetting and making or deleting an engine wait for the chip. Google's `litert_lm_conversation_delete` keeps its signature but no longer waits there.
- **`conversation-outlives-engine`:** a conversation that never answered may be deleted after its engine, as with Google's.

**Groups** (`groups-apart`, `forgetting`). A group is one network on the device. A copy carries the group of its original, and a conversation without a number is a group of its own.

- When the next conversation is of another group, the cache, the last inputs and outputs and the drafter's buffers are filled with zeros first.
- `litert_lm_engine_forget_group()` ends a group's answers and overwrites what the engine holds of it, while the others go on.
- Not overwritten: messages as text, which are freed; buffers given back to the system before; the buffers of the audio and vision encoders; checkpoints that the caller holds; and the last token in a sampler on the chip.

### 4.6 The C interface

`c/turns.h` adds these functions. Google's headers stay as they are.

| Function | What it does |
|---|---|
| `litert_lm_get_ur_features` (`c/ur_features.h`) | Bits: clones leave what others have read (0), a count moves nothing (1), turns may be used (2) |
| `litert_lm_engine_settings_set_max_open_answers` | Bound on open answers. Above 0 it turns the turns on |
| `litert_lm_engine_settings_set_others_share_percent` | 0 to 50, 20 by default |
| `litert_lm_engine_settings_set_enable_reading_chunks` | Progress while a message is read. Off by default |
| `litert_lm_engine_get_useful_answer_count` | How many answers at once are faster together. Always 1 for now |
| `litert_lm_conversation_config_set_group`, `..._set_priority` | For a new conversation |
| `litert_lm_conversation_set_priority` | At any time, from any thread |
| `litert_lm_conversation_get_kept_byte_count` | What deleting this conversation alone would free |
| `litert_lm_engine_forget_group`, `litert_lm_engine_forget_all` | Overwrite and refuse from then on |
| `litert_lm_engine_run_steps` | Run steps from outside, for an engine without threads |

Bit 2 is set by the last change that the turns rest on. Before it, the functions existed but their promises didn't hold yet.

## 5. Where to look hardest

In this order. The first four, and point 9, can give a wrong answer without an error.

1. **The rewrite of attention** (`ur/external/litert-attention.patch`, `MatchAttention` and `SharedMask`). Is there a graph that passes every check and means something else? Look at masks that are spread by joining copies, and at queries folded into rows.
2. **The stored order of a cache** (`StoredCacheEntries` in `runtime/util/tensor_buffer_util.cc`). It repeats the formula of LiteRT's `odml.cache_update`. If LiteRT changes that order and keeps the same size, the check on the size won't notice. The test compares with the formula at our LiteRT commit, so it has to run again with each new LiteRT.
3. **Running states** (`GetRuntimeState`, `UpdateRuntimeState`, `RestoreContext`, `SetCurrentStep` in the executor). Two flags say what the state has read: `recurrent_state_is_ahead` and `recurrent_state_read_pending_token`. Is there a way through switch, copy, step back and cancel that leaves one of them wrong?
4. **The switch between conversations** (`ResourceManager`). The order is keep, clear, bring back. Check each early return: which conversation counts as being in the cache then, and which group? **One fault was found here while this text was written, and is mended:** if two conversations shared a cache and the change between them failed halfway, the old one still counted as being there, but the step and running state were the new one's. Now no conversation counts as being there after such a failure, and those that share this cache answer "unavailable". An executor that can't clear itself goes on without clearing if neither group has a number. That is on purpose and should be judged.
5. **`work-in-steps`.** It rewrites more of Google's own code than any other change (1,003 lines added, 718 removed) and claims to change nothing. Hold the new `session_work.cc` against the two managers that it replaces.
6. **Locks** (`TurnTaker`). Its header says that no other lock is taken while its own is held. `RunStep` lets go of its lock to call `LetGo()` on the previous holder, and starts over afterwards. `Remove` and `EndCancelled` rely on being called by the thread that runs the steps.
7. **Calls from inside a step.** A callback may cancel, send and delete, and in a browser the page may call in while the chip works. `c/turns.h` lists what is allowed. The tests call from a callback. The page's own wait has no test.
8. **Lifetimes.** The verifier's names, buffers that a copy shares, and a conversation deleted after its engine.
9. **What is read from a file** (`EmbeddingRows`, `ModelResourcesStreaming`). A model file is input from outside. Look for sums that overflow, sizes that don't match, and a table's graph that `EmbeddingRows` takes for another one.
10. **#5046.** At `d35372cc` it reads two environment variables, `LITERT_LM_MTP_DRAFTS` and `LITERT_LM_MTP_PROMPT_ROWS`, also in a release build. The second sizes a buffer, and a very large number overflows. Both are out since. The rows that a drafter takes of a prompt are now bounded by what its ring holds.
11. **Long turns with Qwen**, as it was at `d35372cc`. A change between two conversations took 231 ms with Qwen 2B. By the rules in 4.5 a turn among agents then lasts at least 4.6 s. A person who comes ends it at the next step. While the person's answer is open, a turn of the others lasts at least 1.4 s, with a change before and after it, so the person's words stop for about 1.9 s at a time. That was too long: with `slow-change` a turn of the others beside the person lasts half a second at most, and the step that is under way then.

**A second fault, found the same way and mended:** tokens were counted as read before their rows were looked up. If that lookup failed, they still counted, and after a step back the last word was lost. In Google's release the table is in memory, so this hardly happens. With `rows` it is read from the file, so it can.

**These mends came after `d35372cc`,** and are in the second table of section 10. The gate has proven those that have tests.

**The review of 2026-12-31** is in [ENGINE-REVIEW.md](ENGINE-REVIEW.md): eleven findings at `d35372cc`, six of them high. All eleven hold, and all are mended in twelve later commits. The gate has proven each one: its tests fail without the mend, for the reason that its note gives, and pass with it, three times each. This text describes `d35372cc`, not the mended branch.

The review was written before the fork was published, and the commits got other names with that. So the table has both, and the state that it read is `5de6a61e` there.

| Finding | Change | Commit | In ENGINE-REVIEW.md | Tests that fail without it | Tests that pass with it |
|---|---|---|---|---|---|
| ER-01 | `kept-context-is-its-own` | `0e036f43` | `fbb81f79` | 8 | 197 |
| ER-02 | `whether-steps-overwrite` | `808e902f` | `23b2d948` | 11 | 262 |
| ER-03 | `attention-bounds` | `71fc21c9` | `f148b6a4` | 2 | 10 |
| ER-04 | `clones-settings-once` | `1ff928ca` | `07c40704` | 2 | 135 |
| ER-05 | `context-in-the-last-callback` | `b1568494` | `0209c668` | 8 | 546 |
| ER-05 | `context-saved-by-the-next-prompt` | `2c89a7e3` | `c6135302` | 2 | 342 |
| ER-06 | `replaced-cache-is-erased` | `c3b51ee2` | `6dfcc4e4` | 1 | 61 |
| ER-07 | `rows-too-long` | `6583593e` | `fe68b95e` | 6 | 50 |
| ER-08 | `time-looked-at-after-each-piece` | `005c83ab` | `6121bbbf` | 3 | 210 |
| ER-09 | `idle-has-no-share` | `02752bf7` | `234e9ee0` | 9 | 237 |
| ER-10 | `no-memory-for-a-clone` | `2c7e0843` | `a22f6684` | 2 | 137 |
| ER-11 | `nothing-forgotten-in-a-callback` | `69aa3794` | `72612046` | 2 | 207 |

- **ER-08 and ER-09 changed once more after the review was answered.** One test of ER-08 left a conversation running at its end and was corrected. `TheStepsMayComeFromOutside` passes with and without the mend, so it is no longer named as its proof. The engine's own code is the same in both.
- **ER-04 under ThreadSanitizer:** before the patch, 10 reports in each of 4 runs, all of them on the settings that a clone writes while its caller reads them. With the patch none, in its own test and in all 155 tests of `execution_manager_test` and `turn_taker_test`, one run each, with models that stand in. The runs set `ignore_interceptors_accesses=0`. Without it, 8 of the 10 show.
- **Two more of the kind of ER-10** were found and are mended and proven: `no-memory-to-step-back` (missing memory was reported as a text that is too long) and `no-copy-for-nobody` (an answer copied a context that nobody needs).
- **All 186 test programs together** pass at the published commit: 4,283 tests ran, and 61 were skipped because they don't apply to the case.

## 6. Proof

**The rule.** Each change has tests that fail without it, for the reason that its note gives, and pass with it. They use no real model, no network and no luck. A change that only adds something new has no such test, so small breaks of it are kept in `ur/breaks/`, and the tests have to notice each one. `ur/gate.sh` does all of this, three times for each change.

**Where it stands, 2027-01-01, at `5d02efce`:**

| What | State |
|---|---|
| All 186 test programs | pass |
| 83 of 84 patches, the eleven findings of the review included | proven by the gate |
| The last one, `mapping-without-a-name` | not shown yet: only Windows has its fault |
| The framework for iPhones, built from this commit | its four release tests pass. They read the framework and don't ask it anything |
| The engine in a browser, on an iPhone and on Android | not tried on a real device. The iPhone's library answers in the simulator, on the processor. Android's has answered in the emulator, on the processor |
| Linux, Windows, Macs with an Intel processor | no finished library yet |

`PATCHES.md` has the gate's last run, and for each patch how often its tests failed without it and the line that said so.

**The tests that carry most weight** use the engine's fake models. Those predict a checksum of everything that they have read, so one wrong token in a cache or a running state is another answer.

**What the tests can't show:** most of them run on the processor or on a stand-in for a chip that computes nothing. Numbers on a real chip are checked by hand, with three tools: `attention_values` for attention, `ur/verifycheck` for running states, and `ur/sameanswers`, which asks two libraries the same 140 texts and 40 questions.

## 7. Measurements

All on one Mac (M1 Max, WebGPU) that was busy with other work. Read them as ratios. A calm run is planned.

**Google's v0.21.0 against ours**, Gemma 4 E2B, one short question:

| Context | | Google's | Ours |
|---|---|---|---|
| 32,768 | chip time for each token | 18.9 ms | 12.3 ms |
| 32,768 | most memory | 3,471 MiB | 1,650 MiB |
| 4,096 | chip time for each token | 12.1 ms | 12.6 ms |
| 4,096 | most memory | 1,320 MiB | 1,275 MiB |

So a large context now takes about the same chip time for each token as a small one, and 1.3 times its memory. At 4,096 there is little to gain, and nothing was gained. A long text in a large context hasn't been compared yet.

**Other numbers:**

| Change | Before | After |
|---|---|---|
| A copy of a conversation, by the clock (`one-vocabulary-for-all`) | 1.9 to 2.8 s | 0 to 7 ms |
| Memory that each copy keeps for that table | 96 MiB | 0 |
| Upload for a piece of 1,024 tokens (`one-upload`) | 131 MB | 76 MB, by calculation |
| Waits in a round, Qwen's drafter | 8 | 4, or 2 with `mtp_round_<K>` |
| Qwen's second answers in other words than if read in one piece (`last-word-once`) | 10 of 30 | 0 of 30 |

**Answers stay the same.** With 32-bit numbers at a context of 4,096, `attention-reads-the-text-only` gave the same scores to the last digit in 1,320 of 1,320 cases. Above 4,096 tokens many scores differ in 32 bits too, and none of 40 answers did. With the 16-bit numbers that we ship, one of 40 answers was worded differently. Old and new were in both cases about as far apart as the old library is from itself when only the context changes.

**Several sessions at once** (2027-01-01, four runs; Bolt E4B and Gemma 4 E4B; 2, 4 and 8 sessions, texts of 1,000 and 8,000 tokens). All answers that were compared were the same to the letter as alone. Ending one of four sessions took 0.02 to 0.3 s and left the others as they were. Eight long sessions of Bolt took 13.3 GB. In all, four sessions together were neither shown to be faster nor slower than one after the other: in two blocks each, run in turns, the differences were smaller than the spread from run to run. With texts of 8,000 tokens the person's first word comes 23% (Gemma) to 29% (Bolt) later than alone, which is about what the others' share of 20% has to cost. `slow-change` came between the two runs:

| Bolt, short texts | Before | With `slow-change` |
|---|---|---|
| Longest turn of the others beside the person | 1.1 and 4.6 s | 0.53 s |
| The person's first word | 3.0 and 6.4 s | 1.5 to 1.6 s |
| The others' share of the time | | 20 to 24% |

**The check for refused work** (`refused-work`) costs nothing that shows on this Mac: in eight runs of Gemma E2B, with and without it in turns, the middle of the differences was 0.00 ms a step, at 15.6 to 21.4 ms a step. Single pairs differed by up to 1.7 ms either way, so a cost below that can't be ruled out. Metal and the browser aren't measured.

**Copies of a conversation are exact in ours, and not in Google's for two models.** An opening of 2,600 words was copied, and the copy read 2,600 more before the first went on. Five comparisons for each model, on the processor:

| Model | Ours | Google's v0.21.0 |
|---|---|---|
| Gemma 4 E2B, Gemma 4 E4B | 5 of 5 the same | 5 of 5 the same |
| Qwen3.5-2B | 5 of 5 the same | 3 of 5 differ |
| Bolt E4B | 5 of 5 the same | 2 of 5 differ |

**One line break in the prompt changed what Bolt does.** The makers' templates put a line break behind the mark that ends an answer, and the model never writes it. A conversation that went on was therefore read without it, and one that was read anew with it. For one recorded request, Bolt went on with a call in 14 of 15 draws with the break, and in 6 of 16 without. Our templates now put it in front of the turn that follows, so both ways read the same. That is in `ur`, not in the engine.

**One difference isn't explained yet.** After a text of 900 words, Gemma 4 E2B was asked to count. With Google's engine it stopped at "ten", and with ours it went on, three times each. Rounding in 16 bits is likely, but not shown. The same question in 32 bits is planned.

**Pieces of 128 tokens cost an agent that is alone half its reading speed** with two models: 1,000 tokens take Bolt about 2.1 s, and 1.12 s in pieces of 256. Qwen3.5-2B takes 1.23 and 0.67 s. So `longer-pieces` makes 256 the default on a graphics chip, and keeps 128 on the processor. Gemma's files have no length between 128 and 1,024, so it gains nothing.

**Not measured:** clearing the cache between two groups; the 64-row limit; the time that whole rounds and copies on the chip save; DFlash; anything on Windows, Linux or phones.

## 8. Known and not mended

- **A drafter changes a few words** ([#4475](https://github.com/google-ai-edge/LiteRT-LM/issues/4475)). A check computes the same sums in another order than a plain step, and rounds differently. It happens where two words are nearly even. A plain step whose input is moved by the least possible amount changes as many.
- **E2B is slower with the drafter on long texts.** The caller has to leave the drafter off from some length on. That isn't written yet.
- **A browser isn't told when a copy finds no memory.** The conversation then goes on from what lies in the cache. `groups-apart` makes sure that this is never another network's text. The page sees the chip's error and has to end the engine.
- **ML Drift can return zeros** for an output that a later layer reads as well (`MergeMulWithConvolution`). Seen on Metal, not on WebGPU. Our file maker refuses such files.
- **With threads, a clone of a clone can wait for ever** if it is released after a wait for it has timed out. As in v0.21.0.
- **Cut copies and copying between large model and drafter are for WebGPU only.** Metal and OpenCL keep Google's way.
- **A conversation that goes on holds the model's answer exactly as the model wrote it.** One that is read anew holds it without blanks at its start and end, because our templates trim every text, as the makers' own do. No word differs. It concerns about a quarter of the places where Bolt or Gemma says something before a call, and we haven't measured whether it changes an answer. Our templates will stop trimming the model's own words.
- **The drafters' and the verifier's buffers after `forgetting`** are overwritten in code that no test covers.

## 9. Not part of this review

- **One cache for several answers in one run.** Designed, not built. Until then `litert_lm_engine_get_useful_answer_count` is 1.
- **The browser's build** and its JavaScript, beyond the reading of rows.
- **Two changes that wait for a measurement:** rows asked for ahead of the lookup, and another split of work on small Apple chips.
- **Builds for other platforms.** The libraries for Macs with Apple chips, the iPhone and Android (arm64) are built. The last two have run in a simulator and an emulator alone.
- **How `ur` uses all this.** The Go side finds the functions by name and goes by the feature bits. It is on branches of its own.

## 10. All changes, in order

These are the changes of the state that is reviewed here. Read them in this order: each builds on those above it. Not every commit works by itself: from `rows` until `borrowed-weights`, three of Google's own tests fail.

"Lines" counts code without tests. For the changes to LiteRT and ML Drift it is the length of the patch file with its context lines, so the real code is shorter: about 439 of 508 lines for attention, 41 of 102 for `streamed-weights-refused`, 135 of 256 for `streamed-floats` and 218 of 466 for `state-between-steps`. Most of the 729 lines of `products-in-groups` are test tools.

| Change | Commit | Lines | Test target |
|---|---|---|---|
| `runtime-state-local-state` | `9fbda7f0` | +50 / -15 | `llm_litert_compiled_model_executor_checksum_fake_lm_test`, `resource_manager_checksum_fake_lm_test` |
| `recurrent-state-ahead` | `341894fb` | +35 / -0 | `llm_litert_compiled_model_executor_checksum_fake_lm_test`, `resource_manager_checksum_fake_lm_test` |
| `verify-buffer-names` | `a7d3a7bd` | +17 / -5 | `llm_litert_verifier_test` |
| `one-token-answer` | `48534416` | +14 / -1 | `session_advanced_test` |
| `recurrent-copy-on-the-gpu` | `b2135173` | +55 / -1 | `state_webgpu_test` |
| `running-state-drafter` | `3149de2b` | +67 / -3 | `running_state_drafter_test` |
| `attention-reads-the-text-only` | `32f97fbf` | +508 / -0 | `attention_reads_the_text_only_test` |
| `drafter-hand-over-on-the-gpu` | `e9db893f` | +295 / -15 | `llm_litert_mtp_drafter_webgpu_test` |
| `copy-holds-one-bank` | `dabd5a95` | +58 / -17 | `state_test` |
| `copy-holds-the-entries-in-use` | `ac8d5799` | +182 / -22 | `state_webgpu_test` |
| `streamed-weights-refused` | `617d3b34` | +102 / -0 | `streamed_weights_test` |
| `streamed-floats` | `980df425` | +256 / -0 | `streamed_weights_values_test` |
| `raw-weights` | `422f6aeb` | +210 / -1 | `raw_weights_webgpu_test` |
| `one-upload` | `2a0fce7e` | +78 / -10 | `embedding_lookup_uploads_test` |
| `two-pieces-of-a-prompt` | `3a615f7a` | +373 / -0 | `llm_litert_compiled_model_executor_checksum_fake_lm_test` |
| `rows` | `5adcd686` | +1,365 / -17 | `embedder_in_the_file_test` |
| `drafter-that-steps-back` | `84e946ee` | +59 / -12 | `running_state_drafter_test` |
| `step-back-inside-a-round` | `f6e12805` | +144 / -32 | `running_state_drafter_test` |
| `step-back-on-the-gpu` | `55e6578f` | +30 / -10 | `webgpu_tensor_buffer_copy_test`, `llm_litert_mtp_drafter_webgpu_test` |
| `one-vocabulary-for-all` | `4b6cb73d` | +110 / -19 | `llg_constraint_provider_test`, `conversation_test` |
| `counts-of-a-turn` | `1e4310bd` | +57 / -0 | `execution_manager_test` |
| `last-word-once` | `f4b29913` | +99 / -5 | `llm_litert_compiled_model_executor_checksum_fake_lm_test` |
| `clone-at-the-start` | `4b55071e` | +13 / -3 | `resource_manager_checksum_fake_lm_test` |
| `work-in-steps` | `bc40726f` | +1,003 / -718 | `resource_manager_checksum_fake_lm_test` |
| `cancelled-prompt` | `9e0edf1b` | +50 / -7 | `resource_manager_checksum_fake_lm_test` |
| `count-at-once` | `93e46770` | +57 / -4 | `session_advanced_test` |
| `whose-turn` | `29307b69` | +373 / -0 | `turn_plan_test` |
| `pieces-of-a-prompt-bounded` | `ea9c5fce` | +49 / -10 | `llm_litert_compiled_model_executor_test` |
| `sessions-in-turns` | `1e07cb63` | +999 / -133 | `turn_taker_test`, `resource_manager_checksum_fake_lm_test` |
| `open-answers` | `afac7be8` | +410 / -6 | `open_answers_test`, `resource_manager_checksum_fake_lm_test`, `conversation_test` |
| `original-of-a-deleted-clone` | `fae12f6a` | +7 / -2 | `resource_manager_checksum_fake_lm_test` |
| `reading-chunks` | `15341c2e` | +122 / -12 | `resource_manager_checksum_fake_lm_test`, `conversation_test` |
| `made-at-once` | `90c88008` | +75 / -32 | `resource_manager_checksum_fake_lm_test`, `conversation_test` |
| `steps-from-outside` | `032c8c37` | +264 / -41 | `turn_taker_test`, `open_answers_test`, `resource_manager_checksum_fake_lm_test`, `conversation_test` |
| `forgetting` | `9637dc5c` | +663 / -41 | `resource_manager_checksum_fake_lm_test` |
| `turns-in-c` | `11342b0e` | +291 / -20 | `turns_test`, `litert_lm_c_api_common_test` |
| `clone-ends-alone` | `06755b57` | +194 / -32 | `resource_manager_checksum_fake_lm_test` |
| `no-memory-to-keep` | `dc7c028b` | +88 / -38 | `resource_manager_test`, `execution_manager_test` |
| `a-switch-that-fails` | `af923ae6` | +23 / -8 | `resource_manager_test` |
| `groups-apart` | `6294dd51` | +82 / -15 | `resource_manager_test`, `resource_manager_checksum_fake_lm_test` |
| `turns-may-be-used` | `904ce15b` | +23 / -1 | `turns_test` |
| `drafter-rows-on-the-gpu` | `af38b732` | +188 / -71 | `llm_litert_mtp_drafter_webgpu_test` |
| `drafter-whole-round` | `52d54d60` | +240 / -84 | `stateful_drafter_rounds_test`, `llm_litert_mtp_drafter_webgpu_test` |
| `drafter-words` | `ae3b2e7f` | +61 / -8 | `stateful_drafter_rounds_test` |
| `drafter-dflash` | `cb31cb4f` | +1,059 / -4 | `llm_litert_dflash_drafter_test` |
| `state-between-steps` | `c928c253` | +466 / -0 | `state_between_steps_test` |
| `products-in-groups` | `2a1fce87` | +729 / -0 | `cache_products_test` |
| `borrowed-weights` | `aefb1910` | +187 / -13 | `borrowed_weights_values_test`, `model_resources_streaming_test`, `embedder_in_the_file_test` |
| `conversation-outlives-engine` | `303e853d` | +30 / -18 | `conversation_test` |

The four commits of #5046 are `63346313`, `79c17f66`, `cfb88469` and `49db68b0`, 3,061 lines of code. Three changes have a first commit that only prepares: `e6c07ad7` for `drafter-hand-over-on-the-gpu`, `7022eaed` for `copy-holds-the-entries-in-use`, and `087abe5d` for the text of `c/turns.h`. The remaining commits are the gate, its notes and tests.

### What came after the reviewed state

In the order of the branch. `PATCHES.md` has cause, test and cost of each.

| Change | Commit | What goes wrong without it |
|---|---|---|
| `a-switch-between-clones-that-fails` | `ebba4d38` | After a change between an original and its clone that failed, a conversation goes on from whatever lies in the cache. |
| `tokens-that-cant-be-looked-up` | `e0c0f086` | Tokens that could not be read count as read. |
| `rows-of-a-prompt-bounded` | `89aa3ccd` | Qwen's drafter can be told to read more of a prompt than it has room for. |
| `kept-context-is-its-own` | `0e036f43` | A conversation that was kept comes back with its clone's words. |
| `whether-steps-overwrite` | `808e902f` | A clone without memory for its state answers as if it had never seen the prompt. |
| `attention-bounds` | `71fc21c9` | `attention-reads-the-text-only` changes what a model with bounds of another kind computes. |
| `clones-settings-once` | `1ff928ca` | Two threads touch a new clone's settings at once. |
| `replaced-cache-is-erased` | `c3b51ee2` | A cache that grows goes back to the system with the text in it. |
| `no-memory-for-a-clone` | `2c7e0843` | An original or its clone that ends for want of memory says that its text is too long. |
| `rows-too-long` | `6583593e` | A damaged file can name sizes whose product starts again at 0. |
| `dflash-long-rings` | `3b536f3f` | A DFlash drafter is refused for Bolt's long rings. |
| `context-in-the-last-callback` | `b1568494` | With turns, a message to a model that may think stands still for ten seconds. |
| `context-saved-by-the-next-prompt` | `2c89a7e3` | Sending a message to a model that always thinks waits for what it reads. |
| `nothing-forgotten-in-a-callback` | `69aa3794` | An app that forgets conversations from within a callback stops for ever. |
| `time-looked-at-after-each-piece` | `005c83ab` | A page that gives the engine little time gets it back only when a long message is read. |
| `idle-has-no-share` | `02752bf7` | Work for idle times takes a fifth of the time while the person's answer is written. |
| `dflash-constraint-at-the-start` | `a8bc3934` | With a DFlash drafter, an answer that has to follow a rule ends with an error before its first word. |
| `dflash-prompts-end` | `acd5244c` | A DFlash drafter guesses badly behind most prompts, since it has seen nothing of them. |
| `own-outputs` | `1039a629` | A step that reads what it writes is refused by the chip, and the engine goes on. |
| `no-copy-for-nobody` | `63f23b81` | The whole context is copied though nobody needs it, which fails where memory is short. |
| `no-memory-to-step-back` | `4117750a` | An answer that ends for want of memory says that its text is too long, where a context is saved before it or brought back after it. |
| `device-work-check` | `3f1c356b` | Nothing calls it before `refused-work`: it asks WebGPU whether it took the work. |
| `refused-work` | `01317eef` | An answer goes on with wrong words after the chip refused a part of it. |
| `watched-command-queue` | `dd167f71` | With Metal, work that fails later leaves no sign at all, and a wait for it never ends. |
| `metal-work-check` | `cdaa061a` | The check for Metal, over the queue of `watched-command-queue`. |
| `slow-change` | `891a9f00` | A slow change of conversation holds up the person for seconds. |
| `longer-pieces` | `bdccfd23` | An agent that nobody waits for reads Bolt's and Qwen's prompts at about half the speed. |

The other commits after it are the gate's notes, the iPhone's library, which gives out the C interface alone, the settings for Macs with an Intel processor and for Linux and Windows without AVX2, and the headers that say whose each file is.

# ENGINE-NEXT.md: what can still make the local engine faster, smaller and more parallel

A list to test, not a promise. Each item is tried alone, measured against the engine without it, and kept only if it passes the rules in [section 2](#2-how-we-test-and-what-we-keep). [ENGINE.md](ENGINE.md) describes what is built already.

| | |
|---|---|
| State | 2027-01-01. Nothing on this list is in the engine yet, unless its row says so |
| Starting point | Our fork of LiteRT-LM v0.21.0: [urnetwork/litert-lm](https://github.com/urnetwork/litert-lm), branch `ur/v0.21.0` |
| Not for the first version | The first version ships without this list. What it needs is in [section 9](#9-what-the-first-version-needs-and-who-does-it), and comes first |
| Measured on | One Mac (M1 Max, 64 GB, WebGPU) that was busy with other work. Read the numbers as ratios |

**The short version**

1. **Checking several words at once is the key.** Both guessing ahead and several sessions in one step depend on it. For Bolt, 8 words cost 2.5 times one word. Two causes are found (S1, S2). Without them it could be about 1.25 times.
2. **Several sessions in one step could pay even at today's price.** 8 rows for 2.5 steps is up to 3.2 times the total speed for Bolt, and about 2 times for Gemma E4B (P3).
3. **Changing between long conversations is too slow for real turns.** With Bolt in 32 bits and 28,700 tokens each, a change and a short answer take 1.3 to 2.2 seconds. Pointing at the other cache instead of copying it would take almost nothing (P1).
4. **Bolt's output layer takes a quarter of every word,** and runs at half the memory speed of its other layers (S3).
5. **Reading in 16 bits misses the fast kernel** that reading in 32 bits uses, and takes 1.5 times as long (S4).
6. **Words that the tool rules force are still computed one by one** (S5).
7. **Bolt should run everywhere.** A smaller Bolt for phones and the web comes before the other improvements ([B1 to B6](#a-smaller-bolt-for-phones-and-the-web)).
8. **Thinking makes writing speed count most.** With thinking on, a typical run of Bolt writes three times as many tokens. S1, S2, S3 and S6 gain weight by that, and five items for thinking itself are added, TH1 to TH5 ([When a model thinks](#when-a-model-thinks)).

## Contents

1. [Words used here](#1-words-used-here)
2. [How we test, and what we keep](#2-how-we-test-and-what-we-keep)
3. [Where the time goes today](#3-where-the-time-goes-today)
4. [Speed](#4-speed)
5. [Memory](#5-memory)
6. [Parallel sessions](#6-parallel-sessions)
7. [Browsers, phones and other computers](#7-browsers-phones-and-other-computers)
8. [The order of work](#8-the-order-of-work)
9. [What the first version needs, and who does it](#9-what-the-first-version-needs-and-who-does-it)
10. [Not worth building](#10-not-worth-building)
11. [Results](#11-results)

## 1. Words used here

| Word | Meaning |
|---|---|
| Token | A piece of a word. Models read and write in tokens |
| The chip | The graphics chip. A **kernel** is a small program on it |
| Plain step | One pass through the model that writes one token |
| Check | One pass that computes several tokens at once. Each of them is a **row** |
| Guessing ahead | A small second model, the **drafter**, guesses the next tokens, and a check says which are right. Guess and check together are a **round** |
| Cache | What the model keeps of a conversation's text. Each conversation has its own |
| Piece | A part of a long text. It is read in pieces of up to 1,024 tokens |
| Opening | The fixed start of every conversation: instructions and tools |
| Output layer | The last layer. It gives a score to each of the 262,144 tokens |

**How sure we are.** *Measured*: our own run. *Read*: seen in the source. *Computed*: worked out from measured numbers or sizes. *Reported*: somebody else's number. *Idea*: nobody has tried it here.

## 2. How we test, and what we keep

**Every item goes through the same five steps:**

1. **First test.** The cheapest run that could show that the item is not worth it. Many need no new code.
2. **Build it behind a switch.** One library then measures with and without.
3. **Count.** A test counts what the item saves, such as bytes, waits or steps. It fails without the change and passes with it.
4. **Time it.** With and without in turns, at least six pairs, on a quiet Mac. Compare the chip's own time and the whole answer.
5. **Keep or drop.** What is dropped leaves the branch. Its numbers stay in [section 11](#11-results), so that nobody tries it twice.

**An item is kept if all of these hold:**

| | Rule |
|---|---|
| Speed | At least 3% faster, and more than the runs differ among themselves |
| Memory | At least 100 MB less at the peak (proposed) |
| One session alone | Not more than 3% slower, in first token, tokens a second and memory |
| Other chips and models | None more than 3% slower. Otherwise the item is on only where it helps |
| Answers, if the numbers stay the same | The same words as before, when the likeliest token is taken each time. Where two tokens are almost even, compare the scores |
| Answers, if the numbers change (fewer bits, another kernel's rounding) | The nine practice tasks, at least 8 runs each, no worse than before |
| Several sessions | No session ever says another one's secret word, also when sessions are cancelled or memory runs out |
| The log | No work that the chip refused |

**The same cases for everything:**

| | |
|---|---|
| Models | Bolt (32 bits), Gemma 4 E4B, Gemma 4 E2B, Qwen3.5-2B |
| Room for | 4,096 and 32,768 tokens |
| Text read | 500, 8,000 and 28,000 tokens |
| Answers | a tool call and a plain text |
| Sessions | 1, 2, 4 and 8 |

Passing alone is not enough. Everything that was kept is measured once more together, because some items use the same spare time.

## 3. Where the time goes today

**One token** (measured, room for 32,768 tokens, short text, busy Mac):

| | Chip works | Token takes | Chip idle |
|---|---:|---:|---:|
| Bolt | 24.8 ms | 32 to 36 ms | 22 to 30% |
| Gemma E4B | 18 ms | 29 to 34 ms | 39 to 47% |
| Gemma E2B (room for 4,096) | 13 to 14 ms | 28 to 29 ms | 51 to 53% |

The idle share is high partly because the Mac was busy. A quiet run has to confirm it.

**One step of Bolt, kernel by kernel** (measured, one run, 32 bits, room for 8,192, about 3,900 tokens read):

| | One token | Check of 8 | |
|---|---:|---:|---|
| Products with the model's weights | 13.3 ms | 25.9 ms | S2 |
| of these, the output layer | 4.7 ms | 3.9 ms | S3 |
| Attention | 2.9 ms | 15.2 ms | S1 |
| Everything else | 1.9 ms | 3.4 ms | S10 |
| **Together** | **18.0 ms** | **44.5 ms** | **2.5 times** |

The drafter's guess takes another 9.6 ms. A round therefore costs about three plain steps, and brings 2.6 tokens in tool calls and 3.7 in plain text. So guessing does not pay in tool calls yet.

**Reading 1,024 tokens with Bolt** (measured, same runs): 815 ms in 32 bits, 1,231 ms in 16 bits.

## 4. Speed

### The first five

**S1. Fast attention for a few tokens at once**
- **Known:** a single token uses a fused attention kernel. The source excludes several tokens on purpose: a check "keeps its mask" and goes the long way (read). It costs 15.2 ms instead of 2.9 (measured). Half of that is one small softmax kernel that moves very little data.
- **Change:** let the fused kernel take 2 to 8 tokens, with the mask. If that is too much, mend the softmax kernel first.
- **Could bring:** up to 9 ms of the 44.5 (computed, if 8 tokens cost twice one).
- **First test:** the two kernels alone, 1, 2, 4 and 8 tokens over 1,000 to 30,000 entries.
- **Helps:** guessing ahead, and P3. **Effort:** medium.

**S2. Faster weight products for a few tokens at once**
- **Known:** the weights are read at about 270 to 320 GB/s for one token, and at 130 to 160 for eight (measured). Ideally eight tokens need the same one reading. llama.cpp and MLX both gained a lot from kernels made for 2 to 16 rows (reported: [#29869](https://github.com/ggml-org/llama.cpp/pull/29869), [#4712](https://github.com/ml-explore/mlx/pull/4712)).
- **Change:** a kernel for 2 to 8 rows that multiplies small matrices at a time. Apple's chips have instructions for that.
- **Could bring:** up to 12 ms of the 44.5 (computed). S1 and S2 together: a check for about 1.25 plain steps. A round would then cost about 1.8 steps for 2.6 tokens.
- **First test:** one layer alone, today's kernel against Google's matrix kernel and a new one, 1 to 16 rows.
- **Helps:** guessing ahead, and P3. **Effort:** medium to large.

**S3. Bolt's output layer**
- **Known:** 671 MB in 8 bits, 4.7 of 18.0 ms for each token. It runs at 145 GB/s, about half of what the other layers reach (measured).
- **Change, two ways:** (a) split its work in another way, so that it reaches the others' speed. (b) Store it in 4 bits, which also saves 335 MB.
- **Could bring:** (a) about 13% of a step, (a) and (b) together about 19% (computed).
- **First test:** the layer alone with other group sizes. For (b), the tasks decide, since fewer bits can change answers.
- **Helps:** every token that Bolt writes. Gemma's output layer has to be looked at in the same way. **Effort:** (a) small, (b) a new model file.

**S4. The fast matrix kernel in 16 bits**
- **Known:** reading in 32 bits uses a matrix kernel, and in 16 bits a generic one (measured). By the source, the matrix kernel takes 16 bits too, and the graphics library offers the form for it (read). Why it isn't chosen is open.
- **Change:** find out why, and choose it if it is faster.
- **Could bring:** up to a third less time to read in 16 bits (computed from the 32-bit time).
- **First test:** log which forms the chip offers and what the rule answers. That takes one start.
- **Helps:** Macs with 16 and 18 GB, and probably Gemma, which runs in 16 bits. **Effort:** small, if it is only the choice.

**S5. Write forced words without a step**
- **Known:** the tool rules often leave only one possible continuation, such as the name of an argument. The library that holds these rules can name such tokens (read: `llg_matcher_compute_ff_tokens`). Our engine never asks it, and computes each of them.
- **Change:** write them at once, and read them together as one small piece.
- **First test:** count the forced tokens in our recorded runs. This needs no chip. Under 10% of the tokens in tool calls: drop it.
- **Watch:** text can be cut into tokens in more than one way. The forced ones must be those that the model itself would have written.
- **Helps:** every tool call, on every model and chip. **Effort:** small to medium.

### The others

| # | Item | What is known | First test | Effort |
|---|---|---|---|---|
| **S6** | **Less work on the processor between tokens** | The chip waits 22 to 50% of the time. Google has an open change that prepares each token's inputs once and reuses them ([#5142](https://github.com/google-ai-edge/LiteRT-LM/pull/5142)) | Take #5142 alone, and measure the idle share | Small |
| **S7** | **Start the next step before the last token is back** | Needs the table of embeddings on the chip. 1.2 to 1.9 times elsewhere (reported). Bolt's table is 2.8 GB, so E2B first. It can't be used where the tool rules choose on the processor | Idle share on a quiet Mac. Under 15%: drop it | Large |
| **S8** | **Cheaper guesses** | 2.8 of the 9.6 ms of Bolt's guess are its output layer over all tokens (measured). A list of likely words is supported already, and Qwen's new drafter uses one | Guesses right with lists of 32,000 and 64,000 words, on a processor | Small, new drafter file |
| **S9** | **Guess only where it pays** | Gains differ by kind of text. E2B is slower with its drafter on long texts (measured) | After S1 and S2: tokens a second by kind and length. Then one rule per model | Small |
| **S10** | **The time between kernels** | Kernels add up to 18.0 ms, but the chip was busy for 24.8 in other runs. One token takes 717 kernels (measured) | Both numbers in one run. If the gap is real, join small kernels, such as the 212 that normalize values | Medium |
| **S11** | **Guess by copying from the text** | Agents repeat names, paths and lines. Reports differ widely: 2.7 to 3.5 times faster, and 2 to 4 times slower | Count right guesses in our recorded runs. No chip needed | Medium, after S1 and S2 |
| **S12** | **Read long texts faster with a drafter on** | The drafter needs the model's inner values of the last 1,024 tokens. They are read in pieces of 256, at 1.5 ms a token instead of 0.8 (measured) | Get them from the piece of 1,024. Could bring 0.7 s for each long message (computed) | Medium, new file |
| **S13** | **Prepare the tool rules once for each list of tools** | The table of the vocabulary is shared already. The rules themselves are still made anew for each message | Time for our real tool lists. Under 20 ms: drop it | Small |
| **S14** | **Openings kept on disk** | First token after 46 to 86 ms from a kept copy, 2.0 to 2.2 s without (measured in Chrome, E2B). Decided: Google's file format, encrypted (CO-288) | Save and load one opening. Scores equal to a fresh reading | Medium |
| **S15** | **Ask for table rows ahead** | Written on a branch of its own. Google claims 1.3 to 2.2 times faster reading when the tables aren't in memory yet | Reading after a fresh start, with and without (CO-287) | Done, to be measured |
| **S16** | **Google's newer kernels** | Since our base, Google has reworked the sums in the kernel for weight products, and how it unpacks 4 and 8 bits | Take both changes alone onto our base | Small |
| **S17** | **Metal instead of WebGPU on Apple devices** | In llama.cpp on an M3: 104 against 42 tokens a second (reported). M5 chips have matrix units that our kernel library uses only through Metal (read) | Google's engine built for Metal, E4B and Bolt, same questions. Checks of a few rows were not faster on Metal here | Large: several of our changes are for WebGPU only |
| **S18** | **More of Bolt in 4 bits** | Bolt's weights take 3.7 GB, E4B's 2.0. The chip needs 24.8 ms against 18.0 | Which layers lose least, then the tasks. NVIDIA lost 3 points with tuned rounding and 8 without (reported) | Large, new file |
| **S19** | **Faster start of a model** | 4 to 17 s, by model (measured). See M4, which also skips converting the weights | Split the start into reading, uploading, converting and preparing | Medium |
| **S20** | **Qwen's guesses** | The new drafter gives 3.4 of at most 4 tokens a round (measured on a processor). Its speed on the chip is not known | Whole answers with and without, three rounds in turns | Done, to be measured |

### When a model thinks

Bolt is planned to ship with its thinking on (CO-310). In practice runs that had failed before, it then came out right far more often, and wrote much more:

| From the same point to the end of a run, typical | Without thinking | With thinking |
|---|---:|---:|
| Tokens written, all runs | 500 | 1,550 |
| Tokens written, by task | 150 to 840 | 1,170 to 3,140 |
| Tokens read anew, by task | 30 to 1,640 | 180 to 640 |
| Runs that came out right | 13 of 80 | 74 of 80 |

*Measured* on 2027-01-01: five tasks, 16 runs each way, in another engine (llama.cpp). Thoughts were 88% of the tokens written. That engine writes a token of Bolt in 22 ms. Ours takes 32 to 36 ms on a busy Mac. So what shortens each written token now counts most, and what shortens reading counts less.

**What to do, in this order:**

| Order | Item | Possible gain | State | Begin when |
|---|---|---|---|---|
| 1 | **TH1. Earlier thoughts: none, task or all** | With "none" each step reads 209 tokens a second time. With "task" it reads none of them again within a task, but the context grows by about 600 tokens more at each step (counted in 170 steps of Bolt) | One setting of a conversation with three values, on a branch. Its three test programs pass, and ten deliberate breaks were all noticed. Open: the whole gate, the tests around it once more, and a run with a real model. Google's library can only keep all thoughts or cut each one | Now. The first version needs it ([section 9](#9-what-the-first-version-needs-and-who-does-it)) |
| 2 | **TH2. Guess ahead in thoughts and last messages, not in tool calls** | In thoughts 1.13 times as fast today, and 1.88 times with S1 and S2 (computed, see below) | Guessing is built, and switched off. To switch it within one answer takes about 30 more lines, not written yet. No usable time exists: the one run on the chip was in 16 bits, where this drafter guesses nothing right, on a very busy Mac | A quiet Mac is free. One timed pair in 32 bits decides |
| 3 | **S1 and S2. Check several words at once faster** | It makes TH2 pay | Not started | TH2's numbers look good |
| 4 | **S3. Faster output layer for Bolt** | 13 to 19% of every written token (computed), with or without guessing | Not started. Way (a) needs no new model file | After part 1 of the handoff |
| 5 | **S6. Less idle time between tokens** | At most 22 to 30%, together with S7. That is how long the chip waits in each of Bolt's tokens (measured, busy Mac) | Not started | The idle share is confirmed on a quiet Mac |
| 6 | **S7. Start the next step early** | Part of the same 22 to 30% | Idea. It can't be used where the tool rules choose the token. If they leave thoughts free, it could run there. Bolt's table of embeddings is 2.8 GB, which speaks against it | After S6 |
| 7 | **TH3. Think only where it pays** | 31% fewer tokens if Bolt thinks only until its first change to a file (counted) | Not tried with the tasks. The switch is `ur`'s, so agree on it with us | Bolt's 108 practice runs are done |
| 8 | **TH4. Keep the thoughts of a task in the conversation** | A typical run takes 58 s instead of 99 s (computed at 34 ms a token), since less is thought again | Tried in the other engine: 81 of 108 runs came out right instead of 85. Bolt holds on to a first thought that misread the request. So it ships without them | Our tools quote the person's words beside each result. Then the tasks decide again. It needs TH1 |
| Any time | **M1. What fills Bolt's memory** | Thinking adds little: thoughts go into room that is taken from the start. With two long conversations Bolt takes 8.6 GB, and 1.4 to 2.4 GB of that has no name yet | Not started | It needs no new engine code |

**What guessing brings in each part of an answer.** Ten recorded answers of Bolt, 7 guesses a round, counted on a processor. The speeds are computed: a round costs 3.0 plain steps today, and about 1.8 if S1 and S2 work.

| Part | Tokens a round | Guesses right | Speed today | With S1 and S2 |
|---|---:|---:|---:|---:|
| Thought | 3.38 | 34% | 1.13 times | 1.88 times |
| Tool call | 2.51 | 22% | 0.84 times | 1.39 times |
| Last message | 4.46 | 49% | 1.49 times | 2.48 times |

**Tried, and not worth it: TH5, a limit on how long it thinks.** The engine has the setting (`litert_lm_thinking_config_set_thinking_token_budget`). Counted on the 108 practice runs with thinking, a limit of 1,000 tokens a step saves 1% of the tokens and would cut into 14 of the 85 right runs. Count again if another model thinks longer.

## 5. Memory

**M1. Count what fills Bolt's memory.** This comes first, since it decides what else is worth doing. With two long conversations, Bolt takes 8.6 GB in 32 bits and 6.4 in 16 (measured). Weights and caches explain about 6.2 and 5.0 (computed). The rest, 1.4 to 2.4 GB, has no name yet. Method: list every buffer on the chip by size and purpose, as was done for Gemma in Chrome.

| # | Item | What is known | Could bring | First test | Effort |
|---|---|---|---|---|---|
| **M2** | **No second copy while changing conversations** | The peak is above the level: 9.9 against 8.6 GB in 32 bits, 7.0 against 6.4 in 16 (measured) | 0.6 to 1.3 GB at the peak | Goes away with P1. Otherwise change in small parts | Medium |
| **M3** | **Bolt's cache in 8 bits** | Google has an open change for Gemma 4's growing layers ([#5308](https://github.com/google-ai-edge/LiteRT-LM/pull/5308)), and Bolt is built the same way | About 270 MB for each conversation at 32,768 tokens, against 16 bits (computed) | Copying long keys and numbers, then the tasks. Count the peak while reading too: an 8-bit cache switches off one saving in attention | Medium, new file |
| **M4** | **Converted weights in a file on disk** | The system can drop and reread them, so they don't count as the app's own memory. A second start gets faster | 0.8 GB less counted for E2B, 2.0 for E4B, 3.7 for Bolt (computed) | Start twice, and count own memory, mapped pages and hidden copies | Small to medium |
| **M5** | **Waiting conversations on disk** | On 16 GB only two are kept in memory. A third is closed and read again, which takes 37 to 55 s at 28,700 tokens (measured). On a processor the same happens after every pause in which the engine ended: a conversation of about 8,000 tokens with E2B is read again in about 40 s on an M1 Max and about 2 minutes on a Raspberry Pi 5 (calculated from a measured 316 tokens/s). One such conversation is about 300 MB on disk (calculated) | Seconds instead of a minute | Write and read 1 GB, encrypted, then compare the scores. Shares its code with S14 | Medium |
| **M6** | **One opening for all conversations** | Each conversation holds its own copy of the same opening. Sharing it let another engine keep 20 instead of 13 (reported) | 117 MB for each further conversation with E4B and an opening of 4,096 tokens (computed) | After P1: two conversations that point at one opening | Large |
| **M7** | **A cache that grows with the text** | The running conversation has the room of its whole context from the start | 257 MB (E2B), 800 (E4B), 470 (Bolt, 16 bits) at 4,096 tokens (computed) | The cost of one growth step | Medium to large |
| **M8** | **Short-memory layers keep only recent tokens** | 20 of E4B's 24 cache layers look back 512 tokens, but keep all. Bolt's file has this already | 73 to 184 MB (E2B), 309 to 613 (E4B) (computed) | Scores past 2,048 tokens against today's file | Large, new files for model and drafter |
| **M9** | **Load the drafter only when it guesses** | It takes 0.3 to 0.7 GB with Gemma (measured). Guessing is off today | All of that while it is off | Check that an engine without guessing holds nothing of it | Small |
| **M10** | **Scale numbers stored once** | Copied two or three times | 40 to 150 MB (computed) | Turn on the flag that exists | Small |
| **M11** | **End an idle engine sooner** | It waits five minutes. Coming back costs a start, and S14, M4 and M5 make that cheaper | All of the engine's memory | After those three: how often our agents come back within one, two and five minutes | Small |
| **M12** | **Qwen's file** | Made anew: one cache instead of two | 1.2 GB (2B), 3.3 GB (4B) at 32,768 tokens (computed) | Both files are made. Count the live caches after loading | Done for 2B and 4B |

## 6. Parallel sessions

**What works today:** several conversations can be open, and the engine takes turns between them in small steps. Since 2027-01-01 that is shown on real models too: with 2, 4 and 8 sessions at once on Bolt and Gemma E4B, every answer that was compared was the same to the letter as alone (texts of 1,000 and 8,000 tokens).

**P0. The engine as it is, with several sessions at once**
- **Test:** 2, 4 and 8 sessions on Bolt and Gemma E4B, one of them the person's. Every answer has to be the one that the session gives alone. Cancel one, and let memory run out for one.
- **Measures:** the person's wait for the first token beside 1, 3 and 7 others, the total speed, and the longest pause of a session that is writing.
- **Done (2027-01-01, a busy Mac):** no answer mixed up and nothing refused, at most 13.3 GB for Bolt with eight sessions. A turn of the others had no upper limit, which made the person wait. It has one now (`slow-change`).
- **What is left for the items below:** four sessions together were neither shown to be faster nor slower in all than one after the other (two blocks each, run in turns). The differences were smaller than the spread from run to run:

  | Four sessions | Together | One after the other | The person's first word: with others, alone |
  |---|---|---|---|
  | Bolt, 1,000 tokens | 31.7 and 26.1 s | 29.3 and 24.9 s | 0.5 s later, within the spread |
  | Gemma E4B, 1,000 | 23.3 and 28.3 s | 23.8 and 24.6 s | 1.98 and 1.74 s |
  | Bolt, 8,000 | 79.5 and 101.2 s | 73.0 and 76.6 s | 11.65 and 9.02 s |
  | Gemma E4B, 8,000 | 90.2 and 98.0 s | 90.8 and 90.0 s | 19.63 and 15.95 s |

  With long texts the person waits 23% to 29% longer, which is about what the others' share of 20% has to cost.
- **It is the baseline** for all items below. It has to pass before `ur` ships with the engine, so it is done with the first version ([section 9](#9-what-the-first-version-needs-and-who-does-it)). Its numbers come here.

**P1. Change conversations by pointing, not by copying**
- **Known:** a change copies one cache out and another in. That took 14 ms (E2B), 34 (E4B), 33 (Bolt) and 231 (Qwen 2B) with short texts. With 28,700 tokens, a change and a short answer took 1.3 to 2.2 s for Bolt in 32 bits, and 0.5 to 0.8 s in 16 (measured). A turn lasts at least 20 times as long as a change. So with long texts, turns become many seconds long, and sessions wait for each other almost as before.
- **Change:** each open conversation keeps its cache on the chip, and a change only says which one is used.
- **Watch:** Google merged this in November 2026 and took it back three days later ([#4453](https://github.com/google-ai-edge/LiteRT-LM/pull/4453), [#4468](https://github.com/google-ai-edge/LiteRT-LM/pull/4468)). The likely reason is that commands prepared ahead are tied to their buffers. So each conversation needs its own prepared commands, or they are made again at a change.
- **First test:** the time to prepare commands again, and the memory of one set for each conversation.
- **Smaller variant:** copy out only what was added since the last change. It halves the work, but keeps both copies.
- **Helps:** everything below, and M2. **Effort:** medium to large.

**P2. Two sessions in turn on one chip**
- **Known:** while the processor picks one session's token, the chip can compute the other's. The limit is the idle time of [section 3](#3-where-the-time-goes-today).
- **Could bring:** at most 1.3 to 1.5 times in total with short texts, and 1.1 with long ones (computed).
- **First test:** the idle share on a quiet Mac. Under 15%: drop it. S6 and S7 use up the same idle time, so they are measured first.
- **Needs:** P1. **Effort:** medium.

**P3. Several sessions in one step**
- **Known:** the weights are read once for all sessions in the step. Gemma's files can compute 4 tokens at once, and Bolt's new file 8. With different masks, those rows can belong to different sessions (read, not tried).
- **Could bring:** at today's prices, up to 3.2 times the total speed for 8 sessions with Bolt, and 2.0 times for E4B (computed from 2.5 and 3.95 steps for 8 tokens of one session). Each session alone gets slower. Sessions with caches of their own read more, so the real gain is lower. S1 and S2 raise it.
- **First test:** two sessions of 1,000 tokens in one check, each with a secret word.
- **Then:** first one common cache, which is quick to build and good for short texts. After that one cache for each session, which agents with long texts need.
- **Needs:** P1 for caches of their own. **Effort:** large.

**P9. One kept start for all agents, for Bolt and Qwen too**
- **Known:** `ur` keeps the common beginning of all agents once, and each new agent copies it. Gemma gains from that: a copy's first word took 0.3 s. With Bolt each copy reads the beginning again: 2.1 s for a short one (measured), and about 15 s for 8,300 tokens (computed from that). Qwen is the same by reading.
- **The copies themselves are right:** the copy, its original and a new conversation gave the same numbers in all 20 comparisons, for all four models, with long texts (our engine, on the processor).
- **Why it doesn't help today (by reading):** `ur` copies a conversation that has read nothing, and the engine skips what another copy has read already. A model with a running state can't skip.
- **What it needs:** in the engine nothing new, as far as we see. In `ur` a kept start that has read the system text, the tools and the opening mark of the person's turn, and a copy of that for each agent. And a template that reads a message in parts. Qwen's can. For Bolt it is a larger change, since every later message then goes another way through the template, for Gemma too if both share it.
- **First test:** Qwen alone. "Kept is the same as read anew" has to hold token for token.
- **Helps:** every new agent and every new session. **Effort:** small to medium for Qwen, medium for Bolt.

| # | Item | What is known | First test | Effort |
|---|---|---|---|---|
| **P4** | **How often do two sessions want to write at once?** | Every gain of P2 and P3 exists only then | From our agents' records, without a chip. Under 10% of the writing time: P3 can wait | Small |
| **P5** | **Guess or share?** | Both use the same spare work of the chip. In other engines guessing wins with one session, and sharing from two or three on (reported) | After S1, S2 and P3: both, with 1, 2, 3 and 4 sessions. The engine must change over slowly | Small |
| **P6** | **Read several short messages in one piece** | An agent's turn often adds a few hundred tokens. A piece has room for 1,024. Long texts gain nothing | Chip time of 4 pieces of 256 against one of 1,024 | Medium, after P3 |
| **P7** | **The numbers of the turns** | The share of 20% for others beside the person holds: 20 to 24% in the runs with the person (measured), and their longest turn was 0.69 s. What is left is an agent that works alone. Pieces of 256 tokens on the graphics chip follow right after the first publication (patch `longer-pieces`): Bolt then reads 1,000 tokens in 1.12 s in place of about 2.1, Qwen 2B in 0.67 in place of 1.23 (two runs each). Against pieces of 1,024 Bolt still takes 4.8% longer and Qwen 23% (one run with 1,024). **Gemma gains nothing from it**, since its files have only 128 and 1,024: alone, its agent waits 40% (E4B) and 49% (E2B) longer for its first word with 8,000 tokens to read. Better: a length chosen by how long a piece takes on that computer. For E2B 1,024 tokens take 249 ms on an M1 Max, less than 256 tokens with Bolt (275 ms); for E4B they take 840 ms | P0 with other values. Aim: the person never waits more than half a second for others (proposed) | Small |
| **P8** | **Several sessions in one step for Qwen** | It carries a running state that can't be shared the same way | Only if P3 pays for Gemma and Bolt | Largest |

## 7. Browsers, phones and other computers

Everything above is measured on one Mac. An item that helps there can hurt elsewhere, so each platform needs its own first numbers.

| # | Where | Item | First test |
|---|---|---|---|
| **W1** | Browser | **Our own build with all changes.** Chrome took 11.3 GB for E2B with a full context of 32,768 tokens. Four changes that are written should bring it to about 3.0 (computed) | The same run with each of the four on and off |
| **W2** | Browser | **The faster way to pause WASM (JSPI)**, where the browser has it. Start 3.9 to 1.4 s elsewhere (reported) | Both builds in one browser |
| **W3** | Browser | **Name the Apple chip, and split heavy kernels finer.** 1.20 to 1.26 times on an M2 Max (reported) | On and off, on a small and a large chip |
| **W4** | Browser | **Keep prepared commands.** 1.13 to 1.21 times elsewhere (reported) | Commands made for each token |
| **W5** | Browser | **Notice when memory runs out.** Today a conversation can go on with the wrong text. This is a fault, and has to be mended before several sessions run there | Force it, and the answer has to end with an error |
| **D1** | Windows, Linux | **First numbers at all:** speed, memory and right answers on NVIDIA, AMD and Intel. Windows may stop a step that takes over 2 seconds | The standard cases of section 2 |
| **C1** | Any processor | **Cost by the text, not by the room.** On the processor E2B reads 113 tokens a second with room for 32,768, 316 with room for 8,192, and 420 with room for 2,048 (one run each, a busy Mac). The graphics chip had the same fault, and `attention-reads-the-text-only` mended it there. Until then `ur` starts with a room of 8,192 on a processor | The two speeds again, with the attention cut to the rows that hold text |
| **C2** | Any processor | **Take the cache along into a larger room,** so that a conversation that grows isn't read anew. The engine has an executor whose cache grows, but only for files whose lengths are left open, and ours have fixed ones | The same answer after a move from 8,192 to 16,384 as with 16,384 from the start |
| **F1** | iPhone, Android | **First numbers at all,** with heat and battery over ten minutes. One session at a time | E2B with room for 8,192 tokens |
| **F2** | Android | **Short pieces only.** 0.56 to 0.61 GB less at 8,192 tokens (reported by Google). The cost in reading time is not known | Pieces of 128 against 1,024 |
| **F3** | Android, Mali chips | **Plain buffers instead of textures.** 0.49 GB less (reported by one person) | One phone, both ways |

**Apple's Neural Engine and Android's neural chips** wait until after launch (CO-272).

### A smaller Bolt for phones and the web

**The goal: Bolt everywhere.** It is the default model in English, but today's file is too large for phones and for a browser tab. English gets Gemma there until this is done.

**What is in the file today** (6.59 GB):

| Part | Size | Must it be in memory? |
|---|---|---|
| The large table: numbers for each word and each layer, in 8 bits | 2.82 GB | No. Each word needs one row of 10,752 bytes |
| The word table, in 8 bits | 0.67 GB | Today yes |
| The layers: two kinds of weights in 4 bits, one in 16, the rest in 8 | about 3.1 GB | Yes, on the chip |

For comparison: Gemma E2B, which fits phones, is 2.48 GB in all. Gemma E4B has Bolt's structure and is 3.49 GB, with a large table of 0.70 GB. It doesn't fit phones either.

**What to try, in this order:**

| # | Item | What it brings | What is known | Risk for the answers |
|---|---|---|---|---|
| **B1** | **Read the large table from storage,** row by row | 2.8 GB less memory. The download stays as large | A row takes about 0.3 ms from a cold disk in Chrome (measured), about 2% of a word's time. The browser's side is written and has never run with an engine. On phones a mapped file can do the same: not begun | None: the same numbers, bit for bit |
| **B2** | **The large table in 4 bits** | The file shrinks to 5.33 GB | Made once and checked as a file: it loses 0.93% (squared error). No task has run with it. The `localmodel` program makes it again (`bolt-e4b web`, step `table-4-bit`) | Small, by that number |
| **B3** | **The word table in 4 bits** | 0.3 GB less | It loses 0.88% (counted). See also S3, whose output layer is as large | Small, by that number |
| **B4** | **More of the layers in 4 bits,** one kind of weight at a time | Not computed yet | In an early trial NVIDIA's plain 4-bit file passed 0 of 8 tasks, and its mixed one 7 of 24. So not all at once. `bolt_rank.py` is written to find what can bear it, and has never run on the real model | Real |
| **B5** | **Train Bolt for fewer bits** | The large table at 2 bits has about 0.7 GB, as in Google's E4B | Rounding it to 2 bits without training loses 19% | Needs training, then all tasks again |
| **B6** | **A smaller model that learns from Bolt,** of E2B's size | Fits wherever Gemma E2B fits | Nobody has begun. It needs training data, large computers and time | It is a new model, and has to earn its place |

**What to expect** (computed): after B1 to B3 about 3.5 GB still have to be in memory, beside the conversation. That may do for a browser tab on a good computer. For most phones it is probably still too much, and then B4 to B6 decide.

**How to go about it:**

1. **Measure the room first.** How much memory may an app take on the phones that we support, and a page in Chrome, Edge and Safari? That sets the size to reach. Start phones with room for 8,192 tokens, not 32,768.
2. **B1, then B2 and B3 in one file.** Try it on a real phone and in Chrome. For the browser, W1 and W5 come first.
3. **B4 only as far as the tasks allow.**
4. **Then stop and report.** B5 and B6 need training, which costs money and time. The owner decides on them by your numbers.

**When a smaller Bolt is good enough:**

- It does our practice tasks as well as today's file, with thinking on, both run side by side. If it falls behind, it also has to be clearly better than Gemma E2B on the same tasks before anybody gets it by default.
- It answers without running out of memory for a whole conversation, and on a phone for ten minutes without getting too hot (F1).
- It is a file of its own, under a new name. Computers keep today's file.

## 8. The order of work

The items in one step can be tried side by side. Only the measuring needs the chip, one run at a time.

| Step | Items | Why now |
|---|---|---|
| **1. Look first** | A quiet baseline run. Counting from our records: S5, S11, P4. Counting memory: M1. Logging the kernel choice: S4 | Little or no new engine code. Each can end an idea before it costs anything |
| **2. Kernels** | S1, S2, S3 (a), S4, S16 | They decide whether guessing and shared steps pay |
| **3. Changes and calls** | P9 and C1 first, then P1, S5, S6, S13, M4, M9, M10 | Each helps every agent, alone or with others |
| **4. Together** | P3, then P2 and P5. S9 and S20. S14 and M5. P7 | They build on steps 2 and 3 |
| **5. New model files, made in one go** | S3 (b), M3, S8, S12, S18 | One conversion and one long test for all of them. Each change also gets a file of its own, so that we know which one helped |
| **6. The large ones** | S17, S7, S10, M6, M7, M8, P6, P8 | Only what the earlier steps still leave open |

**Before all of them: a smaller Bolt** ([B1 to B6](#a-smaller-bolt-for-phones-and-the-web)). The rest of section 7 runs beside these steps, as soon as each device is at hand.

For models that think, the order is the one in [When a model thinks](#when-a-model-thinks). TH1 comes before step 1, and TH2 belongs to step 1: it is one timed answer.

## 9. What the first version needs, and who does it

These come before everything else on this list. [ENGINE-HANDOFF.md](ENGINE-HANDOFF.md) says where each system stands, and who does what.

| What | Why it can't wait | Who |
|---|---|---|
| Our library built and tried for every app: Mac, iPhone, Android, Windows and Linux | The first version has local models in all apps | The engine's developer |
| The library in the apps, in place of Google's | No app ships it yet | The engine's developer |
| The file of packed weights | Without it Qwen 2B takes 5.7 GB on a processor, with it 2.0 to 2.5 GB | The engine's developer |
| P0: several sessions at once on real models | `ur` opens several conversations | The engine's developer |
| 16 or 32 bits for Bolt on Macs with 16 and 18 GB | It decides what these Macs are offered | The engine's developer |
| Gemma, Bolt and Qwen do the practice tasks in our own engine | Bolt's results so far come from another engine | The engine's developer, with our tasks |
| TH1: the setting for a model's earlier thoughts, through the whole gate | `ur` needs it for Bolt with its thinking on | The engine's developer |
| The model files in parts that fit into our config, and put together again by the api and the engine | Bolt's file is larger than what one file there may have | We |

**How to work on the list after that:**

- Each item starts on a branch of its own, from the tip of `ur/v0.21.0`. What is kept goes onto that branch once the gate has proven it. So each can be measured, kept or dropped alone.
- A chip runs one measurement at a time.
- Nothing is kept by a number from a busy computer.
- A fault in today's engine that turns up on the way is mended at once. W5 is such a fault. It waits only because the first version runs no local model in a browser tab.

## 10. Not worth building

| Idea | Why not |
|---|---|
| Read the cache from disk while writing | At most about 13 tokens a second for Bolt, and 7 for E4B (computed) |
| Drop old parts of a conversation from the cache | Exact copying of names and numbers broke on several models |
| 2 or 3 bits for the weights | The choice to call a tool breaks first: 15% of these choices changed at 2 bits, 4% at 4 (reported) |
| A cache in pages, as servers have it | 3% slower in a trial with 25 sessions (reported). It pays for hundreds |
| Guess and check at the same time on one chip | Both want the same chip (reported: clearly slower) |
| Processor and chip writing together | 7.1 against 7.1 tokens a second on an M4 (reported). They share one memory |
| Two engines side by side | A second copy of the weights, and they still take turns |
| One model split over two computers | 18 down to 5 tokens a second (reported). Whole sessions on different computers make sense |
| Guess ahead without a drafter and without text to copy from | No gain on Apple chips (reported) |
| Keep the weights converted for reading | Converting takes about 4% of a piece's time (measured). Keeping them would take several GB |

## 11. Results

One row for each item that was tried, also for those that were dropped.

| Date | Item | Alone: speed, memory | One session alone | Answers | Kept? |
|---|---|---|---|---|---|
| 2027-01-01 | TH5, a limit of 1,000 tokens a step | 1% fewer tokens (counted) | the same | would cut into 14 of 85 right runs | No |
| | | | | | |

**Sources.** Kernel times: Bolt in 32 and 16 bits, 2027-01-01, one run each. Steps of 8 tokens, token times, changes and memory: runs of 2026-12-30 to 2027-01-01. Tokens with and without thinking: 160 practice runs of 2027-01-01. Reported numbers come from the linked pages and from our four research reports of 2026-12-30 on browsers, memory, cache and parallel sessions. They are other people's, on other computers.

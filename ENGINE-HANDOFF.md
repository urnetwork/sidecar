# Handoff: the local engine, for the developer who takes it over

2027-01-01. You take over our engine for local models: our fork of Google's LiteRT-LM v0.21.0. It runs Gemma 4, Bolt and Qwen3.5. The model files are in their final form, and our own work on the engine has ended.

**Your job has three parts, in this order:**

1. **Get Gemma, Bolt and Qwen working in every app.** The first version needs this. The next section says where each system stands.
2. **Make a smaller Bolt for phones and the web,** so that Bolt can be used everywhere.
3. **Then test the other ideas in [ENGINE-NEXT.md](ENGINE-NEXT.md)** and keep what works: 50 of them, for speed, memory and several sessions at once, and a few more for models that think. Apart from the setting for earlier thoughts, which belongs to part 1, the first version ships without them.

Each part begins once the one before it is done. Where part 2 waits for a device or a long conversion, go on with part 3.

## Part 1: where each system stands

"Answers" means that the model gave right answers on our own library there. **No app ships our library yet.** On Macs with an Apple chip it runs through `ur` on a branch. Everywhere else the apps still list only Gemma, with Google's library.

| System | Our library | Gemma E2B | Gemma E4B | Qwen3.5-2B | Bolt | Missing |
|---|---|---|---|---|---|---|
| Mac, Apple chip | built from an older commit | answers | answers | answers | answers | a new build, a signed release |
| Mac, Intel | built | answers, under Rosetta | not tried | answers, under Rosetta | doesn't fit | a real Intel Mac |
| Linux, x86-64 | built | not tried | not tried | not tried | not tried | every run, also on a real graphics chip |
| Linux, arm64 | not built | | | | | the build, then every run |
| Windows, x86-64 | not finished | | | | | the build, then every run on a PC with a graphics chip |
| iPhone, iPad | built | answers, in the simulator | doesn't fit | not tried | doesn't fit | a real iPhone |
| Android | built once, from an older commit | answers, in the emulator | doesn't fit | answers, in the emulator | doesn't fit | a new build, a real phone |

- **Every library that ships has to come from one commit:** `5d02efce` of the public branch. Those for iPhone, Intel Macs and Linux x86-64 do. Those for Macs with an Apple chip and for Android are older, and have to be built again.
- **The simulator, the emulator and Rosetta used the processor only.** They say nothing about a graphics chip.
- **Bolt has never run on a PC's graphics chip.** If it or Qwen shows a fault there, a file may have to be converted again. That would be the one reason to touch the model files.
- **A browser tab has no local models in the first version.**

**What to do in part 1, in this order.** The commands, the files with their SHA-256, and every branch are in the four notes named under [Where things are](#where-things-are).

1. **Linux x86-64:** the first answers of Gemma E2B and Qwen 2B on the library that is built.
2. **Build what is left** from `5d02efce`: Linux arm64, Android, and Macs with an Apple chip. Then all four models on the Mac's graphics chip once more.
3. **Windows x86-64:** go on with the build. It had come to 2,386 of 6,558 steps without an error. Then two tests of the fork, and the first answers.
4. **Processors without AVX2:** the checks are written and haven't run. Until then the fork says "proof pending" for that patch.
5. **Measure the memory again for `ur`'s model list.** The numbers on `feature/engine-window-next` are far too low and mustn't go out: for Gemma E2B on a processor with room for 8,192 tokens they say 1,550 MiB, and `ur` needs 3,683 without the packed file.
6. **Real models through `ur` itself,** on the processor and on the chip.
7. **Into the apps:** put each library in, set its checksum in the app's build, join the branches, run the apps' tests. **Begin with Macs with an Apple chip:** Bolt is offered there only once the release names our library. Then add each system to Qwen's and Bolt's entries in `infer_manifest.json`, as soon as they have answered there.
8. **Real devices:** a Windows PC and a Linux PC with a graphics chip, an iPhone, an Android phone, an Intel Mac, and a small Mac (a plain M1 with 16 GB). Nothing ships for a system before it has answered on a real one. On the small Mac, Bolt's first word could take about 20 s (computed), and our limit is 15.
9. **The setting for earlier thoughts** (TH1) through the whole gate, and the nine practice tasks on our own engine.

**Known faults, all open:**

- Qwen 2B needs about 490 MiB more when it reads the packed file than when it makes it, on the Intel Mac's library. No answer is wrong.
- With Metal in place of WebGPU, Bolt takes 9 to 49 seconds to answer after a change of conversation, against 0.09. So Macs stay on WebGPU.
- After a cancel, the same conversation can't go on. Go on with a copy made before it.
- A change between two of Bolt's conversations takes 0.3 to 1.3 GB more for a moment.
- On Windows, each engine on a graphics chip may keep two files open until its process ends (read in the source, never counted).
- Google's own library is a way back for Gemma alone. With it, copied conversations go wrong for Qwen and Bolt.

**What needs the owner's yes:** the release page with the finished libraries, every signature, and any run on the owner's devices.

**Which model is the default:** Bolt in every app where the network's language is English, and Gemma in every other language. So Bolt counts most in part 1. People can choose another model by hand, such as Qwen.

**Where Bolt doesn't fit today, English gets Gemma:**

| Device | Why |
|---|---|
| Phones and tablets | Bolt's file has 6.6 GB, and it takes 7 to 8 GB of memory on a Mac |
| Macs with an Intel chip | The engine doesn't use their graphics chip, and a processor alone is too slow for Bolt |
| Computers with less than 16 GB, or without a graphics chip | The same two reasons |

That is only until part 2 is done.

**Read in this order:**

1. This note.
2. [ENGINE-NEXT.md](ENGINE-NEXT.md), section 9 for part 1, and [A smaller Bolt](ENGINE-NEXT.md#a-smaller-bolt-for-phones-and-the-web) for part 2. For part 3, sections 2 (rules), 3 (where the time goes) and 8 (order).
3. [ENGINE.md](ENGINE.md), sections 2 to 5: the rules that every change keeps, and what is built already.
4. `PATCHES.md` in the fork, only for the parts you touch.

## Who does what

| You | We |
|---|---|
| The fork [urnetwork/litert-lm](https://github.com/urnetwork/litert-lm): its changes, and the proof of each one | Pushing to its public branch. The model list, and the files in `config/all` |
| The library on each system: building it, trying it, and bringing it into the apps | The download of the models, in the api and in `ur` |
| Several sessions at once on real models (P0) | The Harness and its tools, and how well each model does its tasks with them |
| 16 or 32 bits for Bolt on small Macs | Whether `ur` passes a model's earlier thoughts on |
| The engine in a browser | Signing and the release |
| A smaller Bolt for phones and the web | How the practice tasks are run and judged |
| Everything in ENGINE-NEXT.md | |

If you find a fault in today's engine, tell us at once, with the smallest case that shows it. Don't wait for a fix of your own.

## Where things are

The work lies on the build Mac. `$WORK` is its shared work folder. You get the path with this note.

| What | Where |
|---|---|
| **Notes with every command, branch and checksum** | `$WORK/ur-engine-platforms/HANDOFF.md`: the library on each system. `$WORK/ur-engine-fork/HANDOFF.md`: the fork, and how a change gets onto its public branch. `$WORK/ur-model-list/HANDOFF.md`: from the model list to the answer. `$WORK/ur-web-engine/HANDOFF.md`: the browser |
| The fork | [urnetwork/litert-lm](https://github.com/urnetwork/litert-lm), branch `ur/v0.21.0`, public since 2027-01-01. `PATCHES.md` there explains each of its patches |
| The gate: proves a change with its test | `ur/gate.sh` in the fork. Its head explains the format of a note in `ur/patches/` |
| Timing of single kernels, as an example | `ur/external/cache_products_times.cc` in the fork |
| A library that prints the time of every kernel | `$WORK/ur-engine-fork/out/steps2-27.3`, from branch `ur/step-times` (`cb65d7d6`, not public). For measuring only |
| The scripts for it | `$WORK/ur-tools/scratch/localmodel`: `turn-steps6.txt` (four runs, one a line), `guess_turns.py` (the runner), `step_table.py <log>` (the table) |
| Its logs for Bolt | `$WORK/ur-qwen/work/qwen-drafter/tmp/bolt42/steps32.log`, `steps32-plain.log`, `steps16-plain.log` |
| Row read-ahead (S15), written but not measured | branch `ur/row-prefetch`, `fdd9ee39`, in `$WORK/ur-web-engine/row-prefetch`. Not public |
| What was measured so far, with limits and logs | `$WORK/ur-localmodel/KNOWLEDGE.md`, rows 141 to 182 |
| Runs a list on the chip, and checks memory and refused work | `$WORK/ur-tools/scratch/localmodel/chip_turn.sh` |
| Waits for a quiet Mac, then measures | `$WORK/ur-engine-fork/tools/calm-night.sh` and `calm-rows.sh` |
| Memory with two conversations. It counts the whole process, not each buffer, so it is only a start for M1 | `two_talks.py`, `turn-mem-32768.txt` and `turn-mem-8192.txt` in the same folder as `guess_turns.py` |
| Recorded runs, for S5 and S11 | `$WORK/ur-qwen/work/runs/bolt100/<trial>/<build>/transcripts/` |
| Notes on how to count S5 and S11 | `$WORK/ur-web-engine/NEXT-SO-FAR.md` |
| Research on browsers, memory, cache and parallel sessions | `$WORK/web-speed-research/reports` |

## The model files

Use these, and check the SHA-256 first. Results from two different files can't be compared. All have room for 32,768 tokens.

| Model | File | Size | SHA-256 |
|---|---|---|---|
| **Gemma 4 E2B**, Google's own | `$WORK/ur-web-engine/models/gemma-4-E2B-it.litertlm` | 2.48 GB | `3bbd6af6e175fec302cf1a0ebbbf13a0dd15a446215e20abec980042d9f27415` |
| **Gemma 4 E4B**, Google's own | `$WORK/ur-web-engine/models/gemma-4-E4B-it.litertlm` | 3.49 GB | `5fe10535721076d52470ace26f54952b1648fbbaf5e56f707e5432a74dc5bd1d` |
| **Bolt E4B**, converted by us | `$WORK/ur-qwen/work/files/NVIDIA-Nemotron-3.5-Bolt-E4B_gate_up_int4_new_ekv32768_own_drawn.litertlm` | 6.59 GB | `21c368ed7cc5a89711deb27a5429ab248ed941e2e68230cfa9bc468e4a8a73db` |
| **Qwen3.5-2B**, converted by us | `$WORK/ur-qwen/work/files/Qwen3.5-2B_new_int4_ekv32768.litertlm` | 1.32 GB | `17495602edf741e028a7da133617e09e714c43950fe1c92741de9be9cc418003` |
| **Qwen3.5-4B**, converted by us, not in the first version | `$WORK/ur-tools/scratch/model-list/4b/file` | 2.70 GB | begins with `6b85b810` |

**With a drafter, for guessing ahead:**

| Model | File | What to know |
|---|---|---|
| Gemma 4 E2B and E4B | the files above | The drafter is inside |
| Bolt, as measured so far | `$WORK/ur-qwen/work/qwen-drafter/tmp/bolt42/dflash-half.litertlm`, 7.33 GB | The times in ENGINE-NEXT.md come from it, in 32 bits |
| Bolt's remade drafter | `$WORK/ur-qwen/work/qwen-drafter/tmp/bolt42/new-drafter-8-4.tflite`, 0.74 GB | For chips that compute in 16 bits. Not joined with Bolt's file yet |
| Bolt cut to 9 layers | `$WORK/ur-qwen/work/qwen-drafter/tmp/rows/cut-checks.litertlm`, 2.65 GB | Checks of 2, 4 and 8 rows, for S1, S2 and P3. Never timed. Not for answers |
| Qwen3.5-2B with its remade drafter | `$WORK/ur-qwen/work/files/Qwen3.5-2B_new_int4_drafter_ekv32768.litertlm`, 1.44 GB | For S20. SHA-256 `228799a9c201d37c32c3d3114d1ff094e801fc6bf69ef018f9fca1ca71f5c978`. Proven on a processor only. Nobody has run it on a graphics chip |

**Not these:** other files in the same folders are older forms, or kept for comparison. `SHA256SUMS` beside them names the faulty ones. Leave out the one that ends in `_dflash` too: on the graphics chip its drafter misses the end of each prompt, unless the engine has our mend for it.

**Treat these files as read-only.** Put a new form beside them, under a new name.

**They are not in `config/all` yet.** The apps will get their models from there, through our own servers. A file of more than 1 GiB will lie there in parts of 1 GiB, which the api and the engine read as one file. That is being built.

## Setting up

1. **Clone the fork** into a folder of your own, outside ours. Set `GIT_LFS_SKIP_SMUDGE=1`, or Git fetches large files that you don't need.
2. **Use Bazel folders of your own** (`--output_user_root`, `--repository_cache`, `--disk_cache`). Don't share ours. Objects from a build that was disturbed got into our shared cache once, and 15 finished proofs had to run again.
3. **Build the library:** `bazel build --config=macos_arm64 //c:litert-lm`, with Bazel 7.6.1. Put Dawn's library from `prebuilt/macos_arm64` beside it.
4. **Check your setup** before you change anything: build `ur/v0.21.0` as it is, and repeat one line of `turn-steps6.txt`.

## Part 2: a smaller Bolt for phones and the web

Bolt is the default in English, and it should be that everywhere. Today's file has 6.59 GB. 2.8 GB of it is one table, of which each word needs a single small row. So the first two steps are clear:

1. **Read that table from storage** instead of holding it in memory (B1). The answers stay the same.
2. **Make the two tables smaller,** in 4 bits (B2, B3). The file shrinks to about 5 GB.

After that about 3.5 GB still have to be in memory (computed). Gemma E2B, which fits phones, is 2.5 GB in all. So phones will probably need more: fewer bits in the layers (B4), or training (B5, B6). **Report to us before any training,** with your numbers. The owner decides on it.

Bolt is converted with the `localmodel` program in our repository `factury`, on a Linux computer with up to 100 GB of memory. It records every step. Every new file gets a new name, and has to do our practice tasks beside today's file. ENGINE-NEXT.md has the details, the order and the rules for when it is good enough.

## Bolt with its thinking on

Bolt is planned to ship with its thinking on, because it does far more of our practice tasks right that way: 85 of 108 instead of 62. It then writes about three times as many tokens, and a person waits for each of them. So these come early. The numbers are in ENGINE-NEXT.md, [When a model thinks](ENGINE-NEXT.md#when-a-model-thinks).

| Order | What | State | Part |
|---|---|---|---|
| 1 | **Earlier thoughts: none, task or all** (TH1) | Written, on branch `ur/pass-thinking` (`c34f74c2`) in `$WORK/ur-engine-fork/LiteRT-LM`. Not public. Its own tests pass. The whole gate is still to run, and no real model has run with it | 1 |
| 2 | **Guess ahead in thoughts and last messages** (TH2), not in tool calls | Counted: 3.38 tokens a round in thoughts, so about 1.13 times as fast today and 1.88 times with S1 and S2. One timed pair in 32 bits on a quiet Mac is missing | 3 |
| 3 | **Check several words at once faster** (S1, S2) | Not started. Only worth it if TH2 looks good | 3 |
| 4 | **Faster output layer for Bolt** (S3) | Not started | 3 |
| 5 | **Less idle time between tokens** (S6, then S7) | Not started | 3 |
| 6 | **Think only where it pays** (TH3) | Counted, not tried. The switch is in `ur`, so we do it together | 3 |
| 7 | **Keep the thoughts of a task** (TH4) | Tried: faster, but fewer runs came out right. To be tried again later | 3 |
| Any time | **What fills Bolt's memory** (M1) | Not started. 1.4 to 2.4 GB have no name yet | 3 |

- **A limit on thinking (TH5) is done:** it saves 1% and would cut into runs that come out right. Leave it off.
- **The default is "none":** Bolt's thoughts leave the conversation after each answer. The model list decides this for each model, not the engine.
- **The scripts and counts** are in `$WORK/ur-tools/scratch/thinking-engine`: `timed.sh` (the timed run), `count.json` (every round that was counted) and `split.py` (makes the table). Don't use the times in `timed16.log`: that drafter guesses nothing right in 16 bits, and the Mac was very busy.

## Your first steps in part 3

| # | Do | Needs the chip? | You learn |
|---|---|---|---|
| 1 | **S5:** count the words in recorded tool calls that the tool rules force | No | Whether S5 is worth building. Under 10%: drop it |
| 2 | **S11:** count how many words a copy from earlier text would guess right | No | Whether guessing without a drafter can pay |
| 3 | **P4:** count how often two of our agents write at the same time | No | Whether several sessions in one step matter to anybody |
| 4 | **S4:** log which matrix forms the chip offers in 16 bits, and what the rule answers | One start | Why reading in 16 bits misses the fast kernel |
| 5 | **Repeat the kernel times** on a quiet Mac, three times each | About a minute a run | Whether the numbers behind S1 to S4 hold |
| 6 | **TH2:** time one answer with thinking, with and without guessing, in 32 bits (`timed.sh`) | Yes, on a quiet Mac | Whether guessing pays while Bolt thinks |
| 7 | **S1, then S2:** attention and weight products for 2 to 8 words | Yes | Whether guessing ahead and shared steps can pay at all |

S1 and S2 decide the most. If a check of 8 words stays at 2.5 times one word, drop or postpone what depends on it.

## Where S1 to S4 start in the source

All of this was found by reading the source and single runs on a busy Mac. The kinds of kernels are certain, the milliseconds are not.

- **S1:** `UsesFusedSdpaKernel` in LiteRT's `sdpa_transposed_support.cc` returns false for more than one word, on purpose: a check "keeps its mask". The check then takes three slower ways. The largest is `fused_sdpa_masked_softmax`, with 7.3 of 15.2 ms.
- **S2:** the products with 4-bit weights grow most, from 4.3 to 10.5 ms. Those with 8 bits grow from 9.0 to 15.4.
- **S3:** Bolt's output layer is one product of 2,560 × 262,144 in 8 bits.
- **S4:** reading uses `conv_wave_matrix` in 32 bits and `conv_generic` in 16. `SupportsConvWaveMatrix` and `IsGoodTaskSizeForAppleConvSimd` decide. By reading, both should say yes.

Read the documents of WebGPU, Dawn and WGSL for what a kernel may use. Much of what one remembers about them is out of date.

## Easy to miss

- **Look for "Validation error" in every log.** When WebGPU refuses a step, the engine goes on today and answers without that step's work. A change can then look fast because it computes nothing.
- **Compare a new kernel with the processor's result first,** and time it after that.
- **16 and 32 bits are two different engines.** They use different kernels. Gemma runs in 16 bits, Bolt in 32 on larger Macs. Measure both.
- **A gain with one session can be a loss with several,** and the other way round. S1 and S2 are the exception: they help both.
- **The chip's own time and the time on the clock differ.** On our busy Mac the chip waited for 22 to 50% of every word. Give both.
- **Commands prepared ahead are tied to their buffers.** That is the likely reason why Google took its own version of P1 back after three days.
- **An 8-bit cache (M3) switches off one saving in attention.** Count the peak while reading too, not only afterwards.
- **A large layer with float weights is probably held twice** (by reading): in ML Drift's `gpu_model_builder.cc`, `GetWeights` for 32-bit floats has no `return` after it hands the work to the chip. Our large layers have 4 or 8 bits, so it may bring nothing. Worth a look for M1.
- **The recorded runs come from another engine** (llama.cpp), not from ours. They are good for counting, not for speed. They hold no token numbers, so the text has to be cut into tokens again.
- **Some test data stays closed,** because it is used to judge our tools later: the folder `hidden` in the recorded runs, `bench/session/judge`, and every `own2` task with an even number. Please don't open them.

## Working side by side

- Work on branches of your own. Once the gate has proven an item, name its full hash to us, and we push it to `ur/v0.21.0`. That branch only grows: no commit on it changes any more.
- The fork's public `README.md` still says that nothing is built for Linux, Windows and Intel Macs. Correct it in your first commit there.
- One branch for each item, with one commit that can be taken out again.
- Each commit has a test that fails without it and passes with it, by [connect's CODESTYLE.md](https://github.com/urnetwork/connect/blob/main/CODESTYLE.md). For a speed item, the test counts what is saved.
- On the build Mac the graphics chip has one user at a time, and our release runs go first. Ask before you measure. A Mac of your own is better, and also shows whether a gain holds on another chip.
- Builds there run at low priority on two cores.
- Nothing is posted on Google's pages or anybody else's without the owner's word.
- Commits carry no lines that name an AI tool.

## What we need back

For each item, one row in section 11 of ENGINE-NEXT.md, also if it is dropped. For a kept item also:

1. the branch and commit,
2. the numbers with and without, on which chip, and how busy the computer was,
3. what it changes for one session alone and for the other models,
4. what it can break.

Start with a short report after steps 1 to 6 above. They may change the order of everything else.

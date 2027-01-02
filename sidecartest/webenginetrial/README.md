# The trial of the browser's local model engine

DESIGN-COMPUTE.md 6.5 wants LiteRT-LM's web engine tried in Chrome, Edge and Safari, under the engine Worker's own CSP, before the browser's adapter is built, and again at each pin of the engine and each browser release that changes WebGPU, storage or Workers. This is that trial. It is run by hand and is in no gate: it needs a GPU, a browser and a model of 2.4 GB. Nothing of it ships.

The engine is `@litert-lm/core` 0.21.0, held to the checksums in `build.sh` and `engine-sums.txt`. The model is Gemma 4 E2B: Google's file for the web, `gemma-4-E2B-it-gpu.litertlm` (made 2026-12-10, published 2026-12-17), and the apps' own, `gemma-4-E2B-it.litertlm` (made 2026-11-16, published 2026-12-14). The older `-web` files of 2026-05-19 and 2026-04-01 are not used.

## Run it

`<work>` is a folder outside the repository.

```sh
npm install --ignore-scripts --save-exact esbuild@0.28.2   # in <work>/tools
./build.sh <work>
./build.sh <work> <name> <folder with our WASM> [our js/packages/core]     # engine=<name>; with our JavaScript the rows are read from storage
./get-model.sh <work> web
./get-model.sh <work> general <the apps' gemma-4-E2B-it.litertlm>
./get-model.sh <work> e4b-general <gemma-4-E4B-it.litertlm>       # and qwen-2b <our own export>
node trial.mjs selftest <work>                             # no browser
node trial.mjs serve <work> & node standin.mjs             # the cases against a stand-in for the engine; no browser
node trial.mjs run <work> shell cases=policy,download,load,digits               # first, with each file: which one is fit at all
node trial.mjs run <work> shell "file=general&cases=policy,download,load,digits"
node trial.mjs run <work> shell                           # or chrome, or edge
node trial.mjs list <work> shell <query> <query>           # one after the other, until a browser is ended from outside
node trial.mjs run <work> shell build=asyncify            # the build for browsers without JSPI
node trial.mjs run <work> shell file=general              # the apps' file; e4b-general and qwen-2b too
node trial.mjs run <work> shell cases=policy,download,curve    # memory and speed at 4K, 8K, 16K and 32K; &watch counts too, &reads=7000 reads one text at every length
node trial.mjs run <work> shell cases=rows                # and layouts: rows of a table from the browser's storage, no model
node trial.mjs requests <work> <run>
node trial.mjs serve <work>                                # Safari: open the address that it prints
```

The starter begins only when macOS says that the memory's pressure is normal (`kern.memorystatus_vm_pressure_level` is 1), with at least 8 GB of memory free or inactive and 40 GB of disk. At critical pressure (4) it ends the run as "starved", which says nothing about the engine. While a `ur-engine` has the graphics chip, the next case waits. The browser to use is `shell`, Chromium's headless shell, which has no icon in the Dock; a headless Chrome shows one, where a person can quit it. A browser that ends before its run does, whoever ended it, ends the whole `list`: `runs/browser-was-quit` says which run it was, and nothing starts again until somebody has asked that person and removed the file. Chrome and Edge run headless with an empty profile that is deleted afterwards, a stand-in for the keychain, and no name but localhost resolving. In Safari a person opens the page in a normal window, since a private one keeps no files, and leaves the tab in front until it says "finished"; the model's file is taken out of Safari at the end.

Four origins of localhost stand in for ur.io, the key origin, the api, and a place that nothing may reach. The engine Worker's CSP is the design's, with the api's address here.

## What passes

Fixed on 2026-12-30, before anything ran, in `key-origin/v1/limits.js`. A number changed after a run makes that run void, and the change is written down here.

| Case | Passes when |
|---|---|
| policy | WebGPU with a real adapter; fetch, eval and importScripts from elsewhere refused and heard; the WASM bytes that were checked are the ones started; nothing refused in the engine's own run |
| download | stopped after 10 chunks and gone on in a new Worker with only the missing ones; every chunk matches the pinned index, a damaged one is fetched again |
| load | twice from the browser's storage, at most 60 s each; the browser grows by at most 4.0 GiB (the file held twice would be 4.45). With our own JavaScript the word tables have to be read by rows from the browser's storage: loaded whole, it fails |
| digits | 24 ids and amounts of 12 to 26 digits, each copied out of a text of 1,000, 2,500 or 4,000 tokens that has no other digit but one more such value: every digit right in all 24 |
| speed | at least 8 tokens a second in each of three turns of 32 tokens, the design's floor |
| tools | of the 40 questions all whole, at least 34 right, 8 of 8 the same in a conversation of their own; at most 5.0 GiB grown. Each step is judged by itself: a look first (listing a folder before a move) counts as wrong, for every model |
| cancel | five times: the reply stops, within 2 s when it is asked from outside, and a right answer from the saved messages comes within 30 s; without JSPI a restarted Worker counts, within 90 s. `hung` says how often it took one |
| opening | ten copies of a kept opening, in one way of two: none knows another's secret, each keeps its own, the first word within 3 s and in half the time without it |
| lost | three times: the GPU device is destroyed mid-reply, the reply ends in an error, a fresh Worker answers right within 90 s |
| reload | four loads: at most 0.5 GiB more after the last than after the first |
| context | at 32,768 tokens with at least 28,000 filled: three facts found, at most 6.5 GiB grown |
| traces | in storage only the model's file and its list of chunks; no database, no cache; no prompt text in the console; nothing refused in the whole run |
| requests | nothing asked for outside the first three origins, by the servers' list and by Chromium's own log |

`digits` was added on 2026-12-30, before anything ran, for LiteRT-LM #3913: older files of Gemma 4 double, drop or swap digits on graphics chips in FP16 once the rotary position passes 2,048, on an M1 Max from about 1,650. The texts of 1,000 tokens are the control: wrong digits there have another reason. What was wrong is asked again in full precision, which is only written down. A file that fails is no good for our tools, whatever its speed.

On a computer that does other work, a case can miss by time alone (load, speed, cancel, opening, lost). The result says so, with the computer's load beside it. It is run again when the computer is quieter, at most twice, and is no failure until then. The numbers stay as they are, and a pass counts. A wrong digit, a wrong tool call, a refused policy and a request to elsewhere are failures at once, with no second try.

Written down without a verdict: 65,536 and 131,072 tokens of context, the drafter (off, on and adaptive in turns without copies; then 60 requests from copies of a kept opening, off and on, for LiteRT-LM #4641 and #5301), `persist()`, and a lost device's recovery in the same Worker.

`&sampler=CPU` lets the processor choose the next word. The sampler on the graphics chip begins the next step before the word is known, so a model with a running state (Qwen) reads the last word of an answer twice, in Google's release as well; our mend is in the fork and not in a web build yet. It matters from a conversation's second turn on.

A build of our own is put beside npm's by `build.sh <work> <name> <folder>`, with its own checksums and npm's JavaScript, and `engine=<name>` runs the cases with it.

Ten cases run only when they are named and serve the engine's own repairs; all but `scores`, `recopied`, `nomemory`, `turns`, `checked` and `anew` have no verdict:

- `curve`: the memory after loading, after a short question and with the context nearly full, and the speed, at each length of the context. `&watch` adds what the engine asks of WebGPU, by `gpu-watch.js`: the bytes written by the processor, the most of them under way at once, the hand-overs. Counts are the same on a busy computer. The counting slows the engine, so no speed of such a run counts.
- `waiting`: what the browser grows by for each conversation that waits beside the running one, all with their context nearly full, at 8K and 32K (`&waiting=2` at most), how long going back to one takes, and whether each still knows its own secret word and no other's. `node trial.mjs kept <work> <run>...` makes the number of conversations of it that a browser may keep, by model and length: what fits under 6.5 GiB for the whole engine, at most 8, none where one conversation alone passes that or where a word was lost (`key-origin/v1/kept.js`). With `&watch` it also counts what the engine itself holds on the graphics chip, which is exact where another program's memory hides the cost of one conversation; the dearer of the two counts.
- `scores`: the score of each token of given replies, beside those that our engine gave them on a Mac's graphics chip (`<model file>.scores.json`, there for `file=qwen-small`). It passes when none is off by more than 0.1. It shows a build that computes other numbers, which an answer in words can hide: here LiteRT frees the weights of the file after it has converted them, in a way that a test on a Mac can't take. Only our own build can say scores.
- `recopied`: a conversation goes on, and can be copied again, after a copy of it is gone. Google's engine without threads, which is a browser's, refuses both (found
  by reading, 2026-12-31; the fork mends it in a5ffdd0a on `ur/turns`). `tools` keeps the copy and uses up the original, so it doesn't meet this.
- `nomemory`: the chip has no memory for the copy of a conversation that has to wait (every new buffer from 1 MB on that stays on the chip is made invalid). In a browser LiteRT
  doesn't look, and the engine goes on as if all had been computed; what it says then is written down. It passes when the device's `uncapturederror` or the engine's own error (`DATA_LOSS`) told of it, the
  doubt was known when the answer was given out, and a new Worker answers right from the messages. For that the Worker gives no answer out before the chip is through
  with its queue; `settled` in `speed`, `tools` and `nomemory` is what that wait took. Every other case fails when the chip refused anything meanwhile, whatever it found: no answer of that engine counts.
- `turns`: only for our engine with our JavaScript, from the fork's branch `ur/web-turns` on. Two conversations are answered at the same time, each keeps its own word, a
  person's answer is through first, and once the chip has refused anything both open answers end with an error and no later one begins. What two conversations of
  different networks take beside two of one is written down: the engine clears its cache between networks.
- `anew`: a conversation that goes on has read what one reads that is opened anew with the same messages: five messages, a tool's call and its result among them, asked in both
  ways, compared by the number of tokens and the answers. `&template=gemma-4` (Gemma, Bolt) or `&template=qwen3.5` takes our template from `<work>/templates/`, held
  against the sum in the model list beside it (`infer_manifest.json`); our engine with our JavaScript takes it from `ConversationConfig.promptTemplate` on; without it the one in the model's file counts.
- `checked`: what it costs that our engine asks the chip after each step whether it refused any of it. 24 answers of 256 tokens in one engine, half of them with the
  answer of the GPU's process, half with one that the Worker gives at once, in the order asked, here, here, asked. The Mac's load stands beside each. What the engine
  does for the question on the processor is in both, so it isn't part of the difference. It passes when all say the same, and fails with an engine that doesn't ask.
- `rows` and `layouts`: how fast the rows of an embedding table are read from the browser's own storage, once with the file out of macOS's file cache (`evict.py`, which looks before each measure) and once with it. `rows` has one row a word, `layouts` a word's numbers in 35 or 42 tables, as Google publishes Gemma E2B and E4B, or side by side.

The memory at each marked place is measured in two ways: the sum over the browser's processes, by which the limits were fixed, and `footprint` over all of them together, which counts once what two processes share.

The trial passes when Chrome, Edge and Safari 27 pass every case with one and the same file. The web's file comes first. If it fails `digits`, or if the apps' own file (2026-12-14, mended for #3913 and made to run in WASM as well, by its commit) passes everything too, the apps' file is the candidate. If Chrome or Edge fails a case with both files, the trial fails, and the adapter isn't built (QD-1656). If only Safari fails, the owner decides. The build without JSPI stands for Safari 26, and a failure there leaves out Safari 26 alone. A fault in the trial's own code is mended and the case run again; both are written down.

## Results

2026-12-30, a Mac with an M1 Max and 64 GB, macOS 27.2.1, busy with other builds.

| Run | File | Cases |
|---|---|---|
| Chrome 159.0.8154.113, first | the web's | policy, download and load pass (loaded in 16.5 s and 9.9 s, 2.5 GiB grown, load 230); nothing asked for elsewhere. `digits` ended by a fault of the trial's own, before a verdict: its text of 4,000 tokens had 3,967. The text's length is now set by the engine's count at that length. Run again. |
| Chrome, second | the web's | policy, download, load and digits pass: 24 of 24 values right. Loaded in 6.1 s and 5.8 s, 2.5 GiB grown, load 139. Nothing asked for elsewhere. |
| Chrome, first | the apps' (`file=general`) | policy, download, load and digits pass: 24 of 24 values right. Loaded in 6.7 s and 6.5 s, 3.5 GiB grown of the 4.0 allowed, load 128. Nothing asked for elsewhere. |
| Chrome, third, all cases | the web's | All pass but `cancel`, which FAILED as it was written. tools 40 whole, 38 right, 8 of 8 the same alone, 3.1 GiB; speed 65 tokens a second; opening 54 ms against 1,940; lost 19 s at most; reload 0.35 GiB more; 28,888 of 32,768 tokens read in 22 s, three of three facts, 3.7 GiB (and 115,396 of 131,072 in 213 s, 4.4 GiB). Load 94 to 142. Nothing asked for elsewhere. |
| Chrome, fourth, `drafter`, and the three cases that the changed check serves | the web's | policy, download, cancel (0.28 s at most), opening and traces pass. The drafter: see below. Nothing asked for elsewhere. |
| Chrome, second, all cases | the apps' | All pass but `context`, which **FAILED by memory**: at 32K the browser had grown by 10.6 GiB (11.5 at most) against 6.5 allowed. The three facts were right, 28,888 tokens read in 38 s; at 65K it refuses, since the file ends at 32,000. No miss by time, so no second try. digits 24 of 24; speed 61 tokens a second; tools 40 whole, 4.9 GiB at most against 5.0 allowed. Load 46 to 119. Nothing asked for elsewhere. |
| Chrome, `speed` in turns: web's, apps', web's, apps' | both | At 8K of context, without a drafter, after the first answer: 65.0 to 65.8 against 61.2 to 61.8 tokens a second, in a story of 512 tokens 63.9 and 62.5 against 61.5 and 61.5. Load 102 to 157. |
| Chrome, our own build of the public source (`engine=plain`), 21:52 UTC | the apps' | policy, download, load, speed and digits pass: 24 of 24 values right, 61 tokens a second. `tools` 40 whole, 38 right, the same two wrong as with Google's WASM, and **FAILED by memory**: 5.03 GiB grown against 5.0 allowed (Google's 4.91). Load 204 to 226. |
| Chrome, our own build with the two patches for floats outside of the graph (`engine=plain-floats`), 23:12 UTC | Qwen3.5 2B, new form (`file=qwen-2b-new`) | policy, download, load, speed and digits pass: 24 of 24 values right, 128 and 130 tokens a second at 8K, loaded in 11.7 s and 16.0 s. Load 319 to 363. Without the patches such a file ends the engine ("memory access out of bounds"). |
| The same, 2026-12-31, 03:57 UTC | Qwen3.5 2B, new form | load passes, `tools` **FAILED**: 37 of 40 calls whole, 25 right, 4 of 8 the same in a conversation of their own. That build has none of our mends for a conversation that is copied, and every question is asked from a copy. Load 215 to 260. |
| The same, 04:00 UTC | Gemma E4B, the apps' (`file=e4b-general`) | policy, download, speed (38.5 to 40.6 tokens a second) and digits pass. `load` **FAILED by memory**: 6.21 GiB grown against 4.0 allowed. No result for `tools`, nor for `curve` in a run of its own at 04:09: a person quit the browser in the Dock both times. Load 163 to 248. |
| The headless shell 159.0.8154.6, the same build, 04:34 UTC | Gemma E2B, the apps' | Its first run with the graphics chip, to compare with Chrome: the same adapter, features and limits; load and speed pass, 3.55 GiB grown, 62.4 tokens a second. Load 127 to 153. |
| The headless shell, the same build, 04:39 UTC | Gemma E4B, the apps' | `load` **FAILED by memory** again, 6.32 GiB grown. `tools` **FAILED**: 39 of 40 whole and right, 8 of 8 the same alone, 7.4 GiB grown against 5.0. The one that isn't whole: an empty answer after a file that doesn't exist. Load 94 to 115. |
| Chrome, the same build, 04:12 to 04:14 UTC | Qwen 2B with its table in four parts, Bolt's form with made-up weights (`bolt-small`, `bolt-small-4`) | policy, download and load pass: 2.98, 0.66 and 0.72 GiB grown. Load 128 to 149. |
| The headless shell, our build with all of our patches (`engine=ours`, npm's JavaScript, so the word tables are in memory), 05:17 UTC | Qwen's form with made-up weights (`file=qwen-small`) | policy, download, load and scores pass: 0.021 at most from our engine on this Mac's graphics chip. |
| The same, 05:18 UTC | Gemma E2B, the apps' | policy, download, load, speed, digits and tools pass: 2.91 GiB grown after loading, 3.91 while asked; 40 whole, 38 right, 8 of 8; 59 to 63 tokens a second. Load 212 to 246. |
| The same, 06:16 and 06:31 UTC | Qwen3.5 2B, new form | policy, download and load pass (1.93 GiB). **The web build passes**: all 40 answers are word for word those of our engine on this Mac with the same file. **The model's tool calls don't**: 40 whole, 33 right, 8 of 8, both times, one under the limit. It was counted as 34 at first: the judge took 425 for an answer that says 42. Every stored run was judged again since; no other changes. |
| The same, 06:40 UTC | Gemma E4B, the apps' | `load` **FAILED by memory**, 4.29 GiB grown against 4.0 (6.32 on the plain build). `tools` **FAILED**: 39 of 40 whole and right, 8 of 8 the same alone, 5.34 GiB against 5.0 (7.40). The one is question 39 again: after a tool's error the model ends its turn without a word. Our engine on this Mac gives the same, on the processor for each of five wordings of the error: the model's own. |
| The same, 06:52 and 06:53 UTC | Gemma E2B, the apps'; Qwen3.5 2B, new form | `recopied` **FAILED** with both: "Dependency task 1 is invalid." for the original and for its second copy, once its first copy was closed. Mended in the fork by a5ffdd0a on `ur/turns`, not in this build. |
| The same, 07:22 and 07:23 UTC | Gemma E2B, the apps'; Qwen3.5 2B, new form | `nomemory` passes with both: the device's `uncapturederror` told of it at once, and a new Worker answered right 4.2 and 4.5 s later. The engine itself said nothing and answered wrong: Gemma "I do not have any information about your boat.", Qwen "Tide", where the other conversation's cat is called Tilde: it went on from the other one's state. |
| The same, 07:26 and 07:29 UTC, again 07:39 and 07:42 | Gemma E2B, the apps'; Qwen3.5 2B, new form | No answer is given out before the chip is through with its queue. **That wait costs** 0.2 ms in the middle and 1.3 ms at most with Gemma (50 answers of `tools`), 6.6 and 7.7 ms with Qwen (48), load 102 to 128. `nomemory` passes with both, both times: the doubt was known when the wrong answers were given out, and a new Worker answered right after 4.4 to 8.9 s. `lost` passes with both. `tools` as before: 38 of 40 with Gemma, 33 with Qwen, no answer doubtful. |
| Google's file without JSPI (`build=asyncify`), headless shell, 07:49 and 07:53 UTC | Qwen3.5 2B, new form; the web's | `cancel` passes by its rule, and **the engine hung every time**: after all 5 cancels with either model nothing answered for 10 s (LiteRT-LM #5302), and a new Worker answered right 15 to 18 s after the cancel. `speed` passes: 131 to 134 tokens a second with Qwen, 65 to 66 with Gemma. `tools` with Qwen **FAILED**: 37 whole, 25 right, 4 of 8 the same alone; Google's engine lacks our mends for its running state. Our build has a repair for the hang (`ur/web/own_wait.js`), which no browser has run yet. |
| The same with our own JavaScript (`engine=ours-rows`), 06:06 and 06:11 UTC | Gemma E2B, the apps' | `load` **FAILED**: the main model borrows the embedder's table, which was no longer in memory, and its upload read another section. Mended in the fork by 075469f9. |

The drafter (written down, no verdict), 8K of context, tokens a second, two rounds each:

| | Off | On | Adaptive |
|---|---|---|---|
| the web's file, ten tool questions | 57.3, 57.4 | 92.8, 92.8 | 92.1, 93.3 |
| the web's file, a story of 512 tokens | 63.9, 64.1 | 66.7, 65.9 | 69.2, 69.3 |
| the apps' file, ten tool questions | 61.6, 61.3 | 92.3, 90.0 | 92.1, 89.8 |
| the apps' file, a story of 512 tokens | 62.1, 63.0 | 57.3, 56.5 | 60.9, 60.5 |

The tool answers are the same in all modes, the story isn't, repeatably. With copies of a kept opening, 60 requests with the drafter and 60 without: no failure (LiteRT-LM #5301) and the same answers.

`cancel`, third run: the reply stopped within 0.25 s all five times, and the next conversation gave the boat's name each time, as "Heliotrope-7731". The check wanted "heliotrope-7731" to the letter, so it called a right answer wrong. The judge of the tool questions and `context` never minded capitals. **The check was changed after the result was seen**: now one comparison serves all, without regard to capitals, digits to the letter as before. For the leak check of `opening` and the console check of `traces` that is stricter; the ten saved answers of `opening` hold no leak by it either. The three cases are run again.

Memory and speed by the length of the context (`curve`, no verdict), Chrome, Gemma E2B, load 172 to 237. GiB by `footprint` over all processes together, after loading, after a short question, and with the context nearly full; tokens a second with the context almost empty:

| Context | The apps' file | The web's file |
|---|---|---|
| 4,096 | 3.4, 3.6, 3.9; 70 | speed 64 |
| 8,192 | 3.4, 3.8, 4.1; 63 | 2.5 at most; 65 |
| 16,384 | 3.4, 4.3, 5.2; 54 | speed 62 |
| 32,768 | 3.5, 5.7, 8.3 to 9.1; 42 | 2.2, 3.1, 3.1; 62 |

The sum over the processes said 10.5 for the apps' file at 32K, because Chrome's Worker and its graphics process share what goes to the chip. 8.3 to 9.1 is over the limit of 6.5 as well, so the failure stands.

Our own build beside Google's WASM on the apps' file, one run after the other (`curve`, 8K and 32K, 22:46 to 23:09 UTC), load 247 to 416. GiB by `footprint` with the context nearly full; tokens a second with the context almost empty, each engine's two runs:

| Context | Our build | Google's |
|---|---|---|
| 8,192 | 4.25, 4.19; 60.8, 61.1 | 4.12, 4.21; 61.9, 61.9 |
| 32,768 | 8.16, 8.33; 41.8, 40.4 | 8.34, 8.34; 41.3, 41.1 |

The same file on our build with all of our patches but the rows (`engine=ours`), 2026-12-31, in the headless shell, load 83 to 200, beside the plain build
there. GiB by `footprint` after loading, and nearly full:

| Context | Patched | Plain |
|---|---|---|
| 8,192 | 2.80, 3.55; 2.62, 3.35 | 3.50, 4.24 |
| 32,768 | 3.15, 5.26; 2.99, 5.26; 3.19, 5.29 | 3.85, 8.26 |

The speed is the same: 61 and 42 to 43 tokens a second, 28,180 tokens of text in 34 to 37 s.

The other two models on the same build, measured once, at rest and nearly full: Qwen3.5 2B 1.95 and 2.08 GiB at 8K, 2.11 and 2.42 at 32K, 131 and 113 tokens a second
nearly full; Gemma E4B 3.85 and 4.46 at 8K, 4.56 and 6.56 at 32K, 40 and 26. The verdicts of `load` and `tools` above are sums over the browser's processes, by which the
limits were fixed; by `footprint` E4B's are 4.02 and 5.10 GiB on this build, 6.10 and 7.18 on the plain one.

Conversations that wait beside the running one, each context nearly full (`waiting`, measured once, all with their own secret word every time), and how many
a browser may keep under 6.5 GiB (`trial.mjs kept`):

| Model, context | One alone | Each more | Kept | Back to one, first word | Read anew |
|---|---|---|---|---|---|
| Qwen3.5 2B, 8,192 | 2.07 GiB | 0.14 | 8 | 0.08 to 0.14 s | 6.9 s |
| Qwen3.5 2B, 32,768 | 2.40 | 0.41 | 8 | 0.23 to 0.72 | 33 to 34 |
| Gemma E2B, 8,192 | 3.28 | 0.07 | 8 | 0.17 to 0.21 | 4.5 to 4.7 |
| Gemma E2B, 32,768 | 5.16 | 0.28 | 4 | 0.39 to 0.47 | 36 to 37 |

Qwen3.5 2B in the new form on our own build of the public source (`curve`, 03:50 UTC), load 216 to 328. GiB by `footprint` after loading and with the context nearly full; tokens a second with the context almost empty and nearly full; a text that nearly fills the context, in words, and the seconds to the first word of the answer:

| Context | GiB | Tokens a second | Text |
|---|---|---|---|
| 4,096 | 2.88, 2.93 | 130 to 134, 127 | 3,522, 4.5 |
| 8,192 | 2.82, 3.14 | 126 to 134, 130 | 7,045, 6.8 |
| 16,384 | 2.93, 3.30 | 133, 120 | 14,090, 17.1 |
| 32,768 | 3.11, 3.96 | 131 to 133, 112 | 28,180, 39.0 |

Gemma E4B, the apps' file, on the same build in the headless shell (`curve`, 2026-12-31, 04:43 UTC), load 108 to 121, in the same form:

| Context | GiB | Tokens a second | Text |
|---|---|---|---|
| 8,192 | 6.06, 6.64 | 41, 39 | 7,045, 13.1 |
| 32,768 | 6.69, 12.09 | 30, 24 | 28,180, 62.4 |

What the engine asks of WebGPU for one long text (`&watch`): with the apps' file the processor writes 3,660 MB, 3,634 MB of them under way at once, in 140 hand-overs; with the web's 131 MB, 130 and 2,819.

Rows of tables from Chrome's storage (`layouts`), out of the cache, load 125: a word takes 4.8 ms in the middle and 12.3 at most with E2B's 35 tables, 5.9 and 19.1 with E4B's 42, and 0.2 and 0.3 in the middle with its numbers side by side. In the cache every form takes 0.1 ms or less. So Gemma's table is to be packed side by side, with the same numbers.

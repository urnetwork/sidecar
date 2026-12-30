# The trial of the browser's local model engine

DESIGN-COMPUTE.md 6.5 wants LiteRT-LM's web engine tried in Chrome, Edge and Safari, under the engine Worker's own CSP, before the browser's adapter is built, and again at each pin of the engine and each browser release that changes WebGPU, storage or Workers. This is that trial. It is run by hand and is in no gate: it needs a GPU, a browser and a model of 2.4 GB. Nothing of it ships.

The engine is `@litert-lm/core` 0.21.0, held to the checksums in `build.sh` and `engine-sums.txt`. The model is Gemma 4 E2B: Google's file for the web, `gemma-4-E2B-it-gpu.litertlm` (made 2026-12-10, published 2026-12-17), and the apps' own, `gemma-4-E2B-it.litertlm` (made 2026-11-16, published 2026-12-14). The older `-web` files of 2026-05-19 and 2026-04-01 are not used.

## Run it

`<work>` is a folder outside the repository.

```sh
npm install --ignore-scripts --save-exact esbuild@0.28.2   # in <work>/tools
./build.sh <work>
./get-model.sh <work> web
./get-model.sh <work> general <the apps' gemma-4-E2B-it.litertlm>
node trial.mjs selftest <work>                             # no browser
node trial.mjs serve <work> & node standin.mjs             # the cases against a stand-in for the engine; no browser
node trial.mjs run <work> chrome cases=policy,download,load,digits               # first, with each file: which one is fit at all
node trial.mjs run <work> chrome "file=general&cases=policy,download,load,digits"
node trial.mjs run <work> chrome                           # or edge
node trial.mjs run <work> chrome build=asyncify            # the build for browsers without JSPI
node trial.mjs run <work> chrome file=general              # the apps' file
node trial.mjs requests <work> <run>
node trial.mjs serve <work>                                # Safari: open the address that it prints
```

The starter refuses with less than 4 GB of free swap. Chrome and Edge run headless with an empty profile that is deleted afterwards, a stand-in for the keychain, and no name but localhost resolving. In Safari a person opens the page in a normal window, since a private one keeps no files, and leaves the tab in front until it says "finished"; the model's file is taken out of Safari at the end.

Four origins of localhost stand in for ur.io, the key origin, the api, and a place that nothing may reach. The engine Worker's CSP is the design's, with the api's address here.

## What passes

Fixed on 2026-12-30, before anything ran, in `key-origin/v1/limits.js`. A number changed after a run makes that run void, and the change is written down here.

| Case | Passes when |
|---|---|
| policy | WebGPU with a real adapter; fetch, eval and importScripts from elsewhere refused and heard; the WASM bytes that were checked are the ones started; nothing refused in the engine's own run |
| download | stopped after 10 chunks and gone on in a new Worker with only the missing ones; every chunk matches the pinned index, a damaged one is fetched again |
| load | twice from the browser's storage, at most 60 s each; the browser grows by at most 4.0 GiB (the file held twice would be 4.45) |
| digits | 24 ids and amounts of 12 to 26 digits, each copied out of a text of 1,000, 2,500 or 4,000 tokens that has no other digit but one more such value: every digit right in all 24 |
| speed | at least 8 tokens a second in each of three turns of 32 tokens, the design's floor |
| tools | of the 40 questions all whole, at least 34 right, 8 of 8 the same in a conversation of their own; at most 5.0 GiB grown |
| cancel | five times: the reply stops, within 2 s when it is asked from outside, and a right answer from the saved messages comes within 30 s; without JSPI a restarted Worker counts, within 90 s |
| opening | ten copies of a kept opening, in one way of two: none knows another's secret, each keeps its own, the first word within 3 s and in half the time without it |
| lost | three times: the GPU device is destroyed mid-reply, the reply ends in an error, a fresh Worker answers right within 90 s |
| reload | four loads: at most 0.5 GiB more after the last than after the first |
| context | at 32,768 tokens with at least 28,000 filled: three facts found, at most 6.5 GiB grown |
| traces | in storage only the model's file and its list of chunks; no database, no cache; no prompt text in the console; nothing refused in the whole run |
| requests | nothing asked for outside the first three origins, by the servers' list and by Chromium's own log |

`digits` was added on 2026-12-30, before anything ran, for LiteRT-LM #3913: older files of Gemma 4 double, drop or swap digits on graphics chips in FP16 once the rotary position passes 2,048, on an M1 Max from about 1,650. The texts of 1,000 tokens are the control: wrong digits there have another reason. What was wrong is asked again in full precision, which is only written down. A file that fails is no good for our tools, whatever its speed.

Written down without a verdict: 65,536 and 131,072 tokens of context, the drafter, `persist()`, and a lost device's recovery in the same Worker.

The trial passes when Chrome, Edge and Safari 27 pass every case with one and the same file. The web's file comes first. If it fails `digits`, or if the apps' own file (2026-12-14, mended for #3913 and made to run in WASM as well, by its commit) passes everything too, the apps' file is the candidate. If Chrome or Edge fails a case with both files, the trial fails, and the adapter isn't built (QD-1656). If only Safari fails, the owner decides. The build without JSPI stands for Safari 26, and a failure there leaves out Safari 26 alone. A fault in the trial's own code is mended and the case run again; both are written down.

## Results

None yet.

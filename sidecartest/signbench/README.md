# Owner 821 signature measurements

The benchmark uses Go 1.27.4's standard-library Ed25519 and ML-DSA-65. It times seed expansion, signing, and verification for each primitive and for the pair. Double signing derives the two HKDF seeds from §6.9 and uses its context with the hedged ML-DSA API. Inputs are synthetic. The Hello operation verifies two typed preimages for one receiver, the binding and the session proof. It performs four primitive verifications. Session negotiation, key lookup, and parsing are outside these timings.

## Capture the target runs

Use the repository's pinned `lowgo` from the Sidecar checkout. Each `SIGNBENCH` line holds one raw JSON round, including the observed Go runtime, target, relevant build tags, and all timing samples.

1. Capture Chrome and export the same standalone page. Set `SIDECAR_SIGNBENCH_GO` to the absolute path to `lowgo`, `SIDECAR_SIGNBENCH_CHROME` to the installed Chrome executable, and `SIDECAR_SIGNBENCH_PAGE` to an HTML output path in the track scratch directory. Run `lowgo test -count=1 -timeout=0 -v -tags sidecar_signbench_driver ./sidecartest/signbench -run '^TestSignBenchBrowser$'`. The test serves the page on loopback. With only the page output path supplied, it exports the file and reports that Chrome did not run. On a host that disables unprivileged user namespaces, Chrome's sandbox cannot start; set `SIDECAR_SIGNBENCH_CHROME_NO_SANDBOX=1` to run the loopback page without it.
2. Run `lowgo test -count=1 -timeout=0 -v -tags sidecar_signbench_driver ./sidecartest/signbench -run '^TestSignBenchIosSimulator$'` from a darwin/arm64 host with the pinned wrapper set as above. The test builds the benchmark against the installed iOS simulator SDK with `ios_extension` and `sdk_mobile_bind`. For execution, set `SIDECAR_SIGNBENCH_SIMULATOR` to the identifier of a booted, isolated test simulator.
3. Capture Apple surrogate memory with `GOMEMLIMIT=32MiB lowgo test -count=1 -v -tags sidecar_signbench_forwardcell ./sidecartest/signbench -run '^TestSignBenchForwardCell$'`. Each of two rounds compiles 1,000 and 3,000 device states under the Apple settings, with synthetic keys live. `SIGNBENCH_FORWARDCELL` records the process limit, compile inputs, state size and heap checkpoints. If the forwarder hands the state to its sink, double signing and checking are measured while that state stays live.
4. With the pinned wrapper set, run `lowgo test -count=1 -timeout=0 -v -tags sidecar_signbench_driver ./sidecartest/signbench -run '^TestSignBenchLegs$'`. It selects only this benchmark for the two Node legs, native code, and the Linux container legs. `SIDECAR_LEGS_IMAGE` can name an image already installed for the chosen architecture. Windows is compile-only. The leg runner logs a reason for each target it cannot run.

Each driver command above sets its own watchdog for its child processes, scaled by `SIDECAR_TEST_TIME_FACTOR`. The driver legs do not import `sidecartest`, so they build without the connect sibling; the forwarding surrogate in step 3 still needs the full sibling layout.

For a single directly provisioned runtime, set `SIDECAR_SIGNBENCH=1` and run `TestSignBench` once to emit both rounds. When running a compiled test binary, pass `-test.run=^TestSignBench$ -test.v` and label the leg with `SIDECAR_LEG`.

Open the exported HTML directly in iPhone Safari, desktop Safari, and Firefox. It embeds the Wasm binary and matching Go runtime script in one file. Choose **Run measurements** and save the two records under **Raw measurements** with the device model, OS and browser version. Those reports represent Wasm on the indicated host. The simulator binary and Apple surrogate have their own reports. The physical iOS extension requires its own run.

## Still owed by device runs

These legs need hardware this Linux host lacks, and no number for them is recorded or estimated: iPhone Safari, desktop Safari, Firefox on the owner's devices (the standalone page), Chrome and Edge on Windows (the standalone page; windows/amd64 Go is compile-only here), the iOS simulator extension-tag binary and native darwin/arm64 (a darwin/arm64 host), and the physical iOS extension's process footprint.

## Read the raw records

Each round prepares warmed crypto objects and measures 200 individual calls per operation. Percentiles use nearest ranks. The raw list keeps zero-duration samples to show when the runtime clock cannot resolve a call. Allocation totals and per-call averages come from a separate 200-call pass. Five separate calls measure before-and-after Go heap and stack counters. Automatic GC is paused for that pass, so unreachable allocations can remain in the sampled heap. A collection encountered during a heap sample is counted. Go's process counters cannot establish the live memory peak or the native extension's process footprint. Retained-key readings hold 32 distinct keys live across a GC and report both raw heap readings. The ML-DSA private object's in-memory size is separate from the allocator's retained-key reading.

The proposed stop rule in `.stack/questions/sig-plan-too-slow-limit.md` awaits the owner. The benchmark reports raw results and the status of each target.
